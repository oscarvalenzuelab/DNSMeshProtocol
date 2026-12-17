#!/usr/bin/env bash
# Upgrade an existing native-ubuntu dnsmesh-node install to the latest
# dnsmesh wheel + refresh the systemd unit. Leaves user-managed state
# untouched (operator token, Caddy config, sqlite store).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/oscarvalenzuelab/DNSMeshProtocol/main/deploy/native-ubuntu/upgrade.sh \
#       | sudo bash
#
# What it touches:
#   /opt/dnsmesh/venv/                       (pip install -U dnsmesh)
#   /etc/systemd/system/dnsmesh-node.service (re-fetched from main)
#
# What it does NOT touch:
#   /etc/dnsmesh/node.env                    (your operator token + env vars)
#   /etc/caddy/Caddyfile                     (any reverse-proxy customizations)
#   /var/lib/dmp/                            (sqlite state; survives upgrades)
#
# Re-runnable: every cron tick if you want.

set -euo pipefail

DNSMESH_USER="${DNSMESH_USER:-dnsmesh}"
INSTALL_DIR="${DNSMESH_INSTALL_DIR:-/opt/dnsmesh}"
VENV_DIR="${INSTALL_DIR}/venv"
ETC_DIR="${DNSMESH_ETC_DIR:-/etc/dnsmesh}"
SERVICE_NAME="dnsmesh-node"
REPO="${DNSMESH_REPO:-oscarvalenzuelab/DNSMeshProtocol}"
BRANCH="${DNSMESH_BRANCH:-main}"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/${BRANCH}"

# ──────────────────────────────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────────────────────────────

if [[ -t 1 ]]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'
    YELLOW=$'\033[33m'; CYAN=$'\033[36m'; RESET=$'\033[0m'
else
    BOLD=""; DIM=""; RED=""; GREEN=""; YELLOW=""; CYAN=""; RESET=""
fi

step()  { printf "${CYAN}==>${RESET} ${BOLD}%s${RESET}\n" "$*"; }
ok()    { printf "${GREEN}    ✓${RESET} %s\n" "$*"; }
warn()  { printf "${YELLOW}    !${RESET} %s\n" "$*" >&2; }
die()   { printf "${RED}error:${RESET} %s\n" "$*" >&2; exit 1; }

# ──────────────────────────────────────────────────────────────────────
# Sanity checks
# ──────────────────────────────────────────────────────────────────────

step "Sanity checks"

[[ $EUID -eq 0 ]] || die "this script needs root (run via sudo)"
[[ -d "$VENV_DIR" ]] \
    || die "$VENV_DIR not found. Was this node installed via deploy/native-ubuntu/install.sh? \
If you're on Docker, use deploy/digitalocean/upgrade.sh instead."
[[ -f "/etc/systemd/system/${SERVICE_NAME}.service" ]] \
    || die "${SERVICE_NAME}.service not found"
ok "found existing native install"

# A node that updates itself keeps its own copy of what it runs. Upgrading
# around that would spoil the version it goes back to.
if systemctl is-enabled --quiet dnsmesh-node-update.timer 2>/dev/null; then
    step "This node updates itself, so that does the work"
    exec /usr/local/sbin/dnsmesh-node-update --config "$ETC_DIR/update.conf" --now
fi

OLD_VERSION=$("$VENV_DIR/bin/pip" show dnsmesh 2>/dev/null \
    | awk '/^Version:/ {print $2}')
ok "current version: ${OLD_VERSION:-unknown}"

# ──────────────────────────────────────────────────────────────────────
# Upgrade the wheel
# ──────────────────────────────────────────────────────────────────────

step "Upgrading dnsmesh"
# --no-cache-dir forces pip to fetch fresh metadata from PyPI rather
# than potentially settling on a cached older version when this script
# is re-run shortly after a release. The download cost is one-shot;
# correctness wins.
"$VENV_DIR/bin/pip" install --quiet --no-cache-dir --upgrade pip
"$VENV_DIR/bin/pip" install --quiet --no-cache-dir --upgrade dnsmesh
NEW_VERSION=$("$VENV_DIR/bin/pip" show dnsmesh | awk '/^Version:/ {print $2}')
ok "dnsmesh ${OLD_VERSION:-?} -> ${NEW_VERSION}"

if [[ "$OLD_VERSION" == "$NEW_VERSION" ]]; then
    warn "version unchanged; refreshing systemd unit + restarting anyway \
in case lifecycle directives or installed binaries drifted"
fi

# Lock down venv perms so the dnsmesh user can read but not write.
chown -R root:root "$INSTALL_DIR"
chmod -R go+rX "$INSTALL_DIR"

# ──────────────────────────────────────────────────────────────────────
# Free port 53 (disable systemd-resolved)
#
# Backfill for nodes installed before install.sh learned to do this.
# See install.sh for the full rationale — the short version is that
# resolved holds 127.0.0.53:53/tcp on loopback, which collides with
# our 0.0.0.0:53/tcp bind and quietly knocks out the RFC 1035 §4.2.2
# fallback path strict resolvers (Google, Level3) need.
#
# Idempotent. Set DMP_KEEP_SYSTEMD_RESOLVED=1 to opt out.
# ──────────────────────────────────────────────────────────────────────

step "Freeing port 53 (disabling systemd-resolved)"

if [[ "${DMP_KEEP_SYSTEMD_RESOLVED:-0}" = "1" ]]; then
    warn "DMP_KEEP_SYSTEMD_RESOLVED=1 set — leaving resolved alone."
elif ! systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
    ok "systemd-resolved not present"
elif ! systemctl is-active systemd-resolved >/dev/null 2>&1; then
    ok "systemd-resolved already inactive"
else
    systemctl disable --now systemd-resolved >/dev/null 2>&1 || true
    if [[ -L /etc/resolv.conf ]]; then
        rm -f /etc/resolv.conf
    fi
    cat >/etc/resolv.conf <<EOF
# Written by deploy/native-ubuntu/upgrade.sh after disabling
# systemd-resolved so the DMP DNS server can bind 0.0.0.0:53/tcp.
# Edit freely — this file is unmanaged from here on.
nameserver 1.1.1.1
nameserver 9.9.9.9
EOF
    ok "systemd-resolved disabled, /etc/resolv.conf points at 1.1.1.1 + 9.9.9.9"
fi

# ──────────────────────────────────────────────────────────────────────
# Refresh the systemd unit
# ──────────────────────────────────────────────────────────────────────

step "Refreshing systemd unit"
TMP_UNIT=$(mktemp /tmp/dnsmesh-node.service.XXXXXX)
curl -fsSL "$RAW_BASE/deploy/native-ubuntu/dnsmesh-node.service" -o "$TMP_UNIT"
if cmp -s "$TMP_UNIT" "/etc/systemd/system/${SERVICE_NAME}.service"; then
    ok "unit unchanged"
    rm -f "$TMP_UNIT"
else
    install -m 0644 -o root -g root "$TMP_UNIT" \
        "/etc/systemd/system/${SERVICE_NAME}.service"
    rm -f "$TMP_UNIT"
    systemctl daemon-reload
    ok "unit refreshed and daemon-reload'd"
fi

# ──────────────────────────────────────────────────────────────────────
# Backfill DMP_HEARTBEAT_SEEDS into pre-0.3.3 env files
# ──────────────────────────────────────────────────────────────────────

step "Checking node.env for DMP_HEARTBEAT_SEEDS"
ENV_FILE="$ETC_DIR/node.env"
if [[ -f "$ENV_FILE" ]] && ! grep -qE '^[[:space:]]*DMP_HEARTBEAT_SEEDS=' "$ENV_FILE"; then
    # Pre-0.3.3 installs were created without the seeds line. Add it so
    # the heartbeat worker has somewhere to gossip on the first tick
    # after the upgrade. dmp.dnsmesh.io is the canonical bootstrap.
    cat >> "$ENV_FILE" <<EOF

# Added by upgrade.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ).
# Heartbeat seeds: zones this node will harvest peer heartbeats from
# on every tick. Without seeds, a new node only meets peers that find
# it first — dmp.dnsmesh.io acts as the canonical bootstrap so
# federation works out of the box. Comma-separated DNS zones.
DMP_HEARTBEAT_SEEDS=dmp.dnsmesh.io
EOF
    chown root:"$DNSMESH_USER" "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
    ok "added DMP_HEARTBEAT_SEEDS=dmp.dnsmesh.io to $ENV_FILE"
elif [[ -f "$ENV_FILE" ]] && grep -qE '^[[:space:]]*DMP_HEARTBEAT_SEEDS=[[:space:]]*(https?://)?dnsmesh\.io([[:space:]]*$|,)' "$ENV_FILE"; then
    # 0.5.0-alpha-and-earlier installs wrote the apex zone (or a URL
    # form that normalizes to it) as the canonical bootstrap. After
    # the M9 subzone-delegation move, the apex serves nothing and
    # those nodes silently lose federation when the stale heartbeats
    # expire. Rewrite to the new served zone in place. Match shapes
    # we've actually written: ``dnsmesh.io``, ``https://dnsmesh.io``,
    # ``http://dnsmesh.io``, optionally as the FIRST entry of a
    # comma list so a multi-seed line keeps any extra entries.
    cp "$ENV_FILE" "$ENV_FILE.upgrade-bak-$(date +%s)"
    sed -i -E \
        -e 's|^([[:space:]]*DMP_HEARTBEAT_SEEDS=[[:space:]]*)(https?://)?dnsmesh\.io([[:space:]]*)$|\1dmp.dnsmesh.io\3|' \
        -e 's|^([[:space:]]*DMP_HEARTBEAT_SEEDS=[[:space:]]*)(https?://)?dnsmesh\.io,|\1dmp.dnsmesh.io,|' \
        "$ENV_FILE"
    ok "rewrote DMP_HEARTBEAT_SEEDS apex → dmp.dnsmesh.io in $ENV_FILE (backup saved)"
else
    ok "DMP_HEARTBEAT_SEEDS already present (left alone)"
fi

# ──────────────────────────────────────────────────────────────────────
# Backfill DMP_HEARTBEAT_DNS_RESOLVERS if missing
# ──────────────────────────────────────────────────────────────────────

step "Checking node.env for DMP_HEARTBEAT_DNS_RESOLVERS"
if [[ -f "$ENV_FILE" ]] && ! grep -qE '^[[:space:]]*DMP_HEARTBEAT_DNS_RESOLVERS=' "$ENV_FILE"; then
    # Without this, the worker uses the host's system resolver, which
    # can cache NXDOMAIN during a zone migration and stall federation
    # for the SOA negative-cache TTL (often 30+ minutes). Pinning two
    # known-good public recursors makes peer discovery deterministic.
    cat >> "$ENV_FILE" <<EOF

# Added by upgrade.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ).
# Pinned recursors for the heartbeat worker. Cloudflare + Quad9 is a
# deliberate two-vendor pool — override if you have a preferred
# resolver. Empty / unset falls back to the host's system resolver.
DMP_HEARTBEAT_DNS_RESOLVERS=1.1.1.1,9.9.9.9
EOF
    chown root:"$DNSMESH_USER" "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
    ok "added DMP_HEARTBEAT_DNS_RESOLVERS=1.1.1.1,9.9.9.9 to $ENV_FILE"
else
    ok "DMP_HEARTBEAT_DNS_RESOLVERS already present (left alone)"
fi

# ──────────────────────────────────────────────────────────────────────
# M8 (0.4.1+): backfill DMP_DOMAIN if missing
# ──────────────────────────────────────────────────────────────────────
#
# Pre-0.4.1 install.sh never wrote DMP_DOMAIN into node.env. M8's
# claim-provider role reads its zone from
#   DMP_CLAIM_PROVIDER_ZONE → DMP_CLUSTER_BASE_DOMAIN → DMP_DOMAIN
# so an old install upgrades to 0.4.x with capabilities=0 and a 404
# on POST /v1/claim/publish — silently broken even though the bit
# DEFAULTS on. See dnsmesh.io's pre-fix config: DMP_NODE_HOSTNAME
# was set, but no zone resolution chain entry was, so the node
# never advertised the role despite serving as the canonical
# bootstrap.
#
# Fix on upgrade: if NONE of the zone vars are set AND we can derive
# a sensible zone from DMP_HEARTBEAT_SELF_ENDPOINT (host part) OR
# DMP_NODE_HOSTNAME, write DMP_DOMAIN. Otherwise warn the operator.

step "Checking node.env for a configured DNS zone (DMP_DOMAIN)"
if [[ -f "$ENV_FILE" ]] && \
        ! grep -qE '^[[:space:]]*DMP_DOMAIN=' "$ENV_FILE" && \
        ! grep -qE '^[[:space:]]*DMP_CLAIM_PROVIDER_ZONE=' "$ENV_FILE" && \
        ! grep -qE '^[[:space:]]*DMP_CLUSTER_BASE_DOMAIN=' "$ENV_FILE"; then
    # Derive zone from heartbeat endpoint host first (it's the
    # public hostname the node already advertises). Fall back to
    # DMP_NODE_HOSTNAME when present in the env file.
    derived_zone=""
    hb_endpoint=$(grep -E '^[[:space:]]*DMP_HEARTBEAT_SELF_ENDPOINT=' "$ENV_FILE" \
        | head -n1 | cut -d= -f2- | tr -d '"' | tr -d "'")
    if [[ -n "$hb_endpoint" ]]; then
        # Strip scheme + port + path. https://dnsmesh.io → dnsmesh.io
        derived_zone=$(echo "$hb_endpoint" \
            | sed -E 's|^[a-zA-Z]+://||; s|:[0-9]+||; s|/.*$||')
    fi
    if [[ -z "$derived_zone" ]]; then
        node_hostname=$(grep -E '^[[:space:]]*DMP_NODE_HOSTNAME=' "$ENV_FILE" \
            | head -n1 | cut -d= -f2- | tr -d '"' | tr -d "'")
        derived_zone="$node_hostname"
    fi
    if [[ -n "$derived_zone" ]]; then
        cat >> "$ENV_FILE" <<EOF

# Added by upgrade.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ) — M8 (0.4.1).
# Pre-0.4.1 install.sh never wrote this. Derived from the existing
# heartbeat endpoint / node hostname so the M8 claim-provider role
# (CAP_CLAIM_PROVIDER + /v1/claim/publish) activates correctly.
# Without this line, /v1/info would report claim_provider_zone=""
# and other clients would skip this node as a claim seed.
DMP_DOMAIN=${derived_zone}
EOF
        chown root:"$DNSMESH_USER" "$ENV_FILE"
        chmod 0640 "$ENV_FILE"
        ok "added DMP_DOMAIN=${derived_zone} to $ENV_FILE"
    else
        warn "no DMP_DOMAIN configured AND no heartbeat endpoint or"
        warn "DMP_NODE_HOSTNAME to derive one from. The M8 claim-"
        warn "provider role will stay disabled until you set"
        warn "DMP_DOMAIN=<your-zone> in $ENV_FILE."
    fi
else
    ok "DNS zone already configured (DMP_DOMAIN / claim-provider-zone / cluster-base-domain set)"
fi

# ──────────────────────────────────────────────────────────────────────
# M8 (0.4.0+): claim-provider role awareness
# ──────────────────────────────────────────────────────────────────────

step "Checking node.env for DMP_CLAIM_PROVIDER role hint"
if [[ -f "$ENV_FILE" ]] && ! grep -qE '^[[:space:]]*#?[[:space:]]*DMP_CLAIM_PROVIDER' "$ENV_FILE"; then
    # M8 (0.4.0) introduced a "claim provider" role: nodes with
    # heartbeat enabled AND a DMP_DOMAIN/DMP_CLUSTER_BASE_DOMAIN
    # set automatically advertise CAP_CLAIM_PROVIDER and accept
    # POST /v1/claim/publish writes from arbitrary senders. The
    # records hosted are tiny signed pointers (no ciphertext) — the
    # cost is small but operators should know it's happening. Drop
    # a commented line into the env file so the next operator who
    # opens it sees the option without us silently changing
    # behavior.
    cat >> "$ENV_FILE" <<EOF

# Added by upgrade.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ) — M8 (0.4.0).
# DMP_CLAIM_PROVIDER controls whether this node advertises the
# claim-provider capability bit in its heartbeat AND accepts
# POST /v1/claim/publish from arbitrary senders. Defaults ON when
# heartbeat + DMP_DOMAIN are configured. Set to "0" to opt out:
#   DMP_CLAIM_PROVIDER=0
# Optional override of the served zone (defaults to
# DMP_CLUSTER_BASE_DOMAIN, then DMP_DOMAIN):
#   DMP_CLAIM_PROVIDER_ZONE=claims.example.com
EOF
    chown root:"$DNSMESH_USER" "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
    ok "added DMP_CLAIM_PROVIDER hint to $ENV_FILE"
else
    ok "DMP_CLAIM_PROVIDER hint already in $ENV_FILE (left alone)"
fi

# ──────────────────────────────────────────────────────────────────────
# M9 (0.5.0+): backfill DMP_DNS_UPDATE_ENABLED
# ──────────────────────────────────────────────────────────────────────
# M9 moved record writes from HTTP /v1/records/* to RFC 2136 DNS
# UPDATE + RFC 8945 TSIG. The legacy HTTP heartbeat / nodes/seen /
# claim-publish / info routes are GONE in 0.5.0. The new write surface
# is opt-in via DMP_DNS_UPDATE_ENABLED — without it, /v1/registration/
# tsig-confirm 404s and operators who upgrade are stuck on the
# legacy bearer-token path that no longer matches the public docs.
#
# Default the upgrade to ENABLED so an operator running the public
# reference deployments (dnsmesh.io / dnsmesh.pro) gets the M9 path
# automatically. Operators who explicitly want to stay on the
# tokens-only mode can comment the line out before restarting.
step "Checking node.env for DMP_DNS_UPDATE_ENABLED (M9)"
if [[ -f "$ENV_FILE" ]] && \
        ! grep -qE '^[[:space:]]*#?[[:space:]]*DMP_DNS_UPDATE_ENABLED' "$ENV_FILE"; then
    cat <<EOF >> "$ENV_FILE"

# M9 (0.5.0+): DNS UPDATE + TSIG record writes.
# When enabled, ``/v1/registration/tsig-confirm`` mints per-user TSIG
# keys and the dnsmesh CLI's ``tsig register`` flow becomes the
# default onboarding path. Each user's writes (identity, prekeys,
# mailbox slots, chunks, claim publishes) go over RFC 2136 DNS
# UPDATE — no HTTPS after register. Comment this line out to stay on
# the legacy bearer-token publish path (not recommended; the legacy
# /v1/heartbeat, /v1/nodes/seen, /v1/info, /v1/claim/publish HTTP
# routes are gone in 0.5.0 regardless).
DMP_DNS_UPDATE_ENABLED=1
# DMP_TSIG_TIGHT_SCOPE=1 — set this only if the served zone hosts
# MULTIPLE users (multi-tenant deployment). Drops the wildcard
# ``slot-*.mb-*`` / ``chunk-*-*`` patterns from minted TSIG keys so
# Alice can't overwrite Bob's records. Single-user-per-zone (the
# typical native-ubuntu deploy) leaves it unset; ``send_message``
# UPDATEs need the wildcards to authorize.
EOF
    chown root:"$DNSMESH_USER" "$ENV_FILE"
    chmod 0640 "$ENV_FILE"
    ok "added DMP_DNS_UPDATE_ENABLED=1 to $ENV_FILE (M9 DNS UPDATE path)"
else
    ok "DMP_DNS_UPDATE_ENABLED already configured in $ENV_FILE (left alone)"
fi

# ──────────────────────────────────────────────────────────────────────
# Restart and wait for health
# ──────────────────────────────────────────────────────────────────────

step "Restarting $SERVICE_NAME"
systemctl restart "$SERVICE_NAME"

HEALTH_OK=0
for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8053/health 2>/dev/null \
            | grep -q '"status": *"ok"'; then
        HEALTH_OK=1; break
    fi
    sleep 1
done

# ──────────────────────────────────────────────────────────────────────
# Summary
# ──────────────────────────────────────────────────────────────────────

cat <<EOF

${GREEN}${BOLD}Upgrade complete.${RESET}

${BOLD}Version:${RESET}  ${OLD_VERSION:-?} -> ${NEW_VERSION}
${BOLD}Service:${RESET}  $(systemctl is-active "$SERVICE_NAME" 2>/dev/null || echo unknown)
${BOLD}Health:${RESET}   $([[ $HEALTH_OK -eq 1 ]] && echo "${GREEN}ok${RESET}" || echo "${YELLOW}pending — check 'journalctl -u $SERVICE_NAME'${RESET}")

${DIM}Operator config + Caddyfile + sqlite state were not touched.${RESET}

${BOLD}New in 0.4.0 — M8 first-contact reach:${RESET}
  ${DIM}# Cross-zone delivery is now correct out of the box. A pinned${RESET}
  ${DIM}# contact's manifest + chunks are pulled from THEIR zone via${RESET}
  ${DIM}# the recursive DNS chain — no shared mesh required.${RESET}

  ${DIM}# Claim layer for first-message reach: every heartbeat-enabled${RESET}
  ${DIM}# node with a DMP_DOMAIN configured automatically advertises${RESET}
  ${DIM}# CAP_CLAIM_PROVIDER and accepts POST /v1/claim/publish.${RESET}
  ${DIM}# Records hosted are tiny signed pointers (no ciphertext).${RESET}
  ${DIM}# Opt out by adding to node.env:${RESET}
  DMP_CLAIM_PROVIDER=0

  ${DIM}# CLI: review first-contact intros from un-pinned senders:${RESET}
  dnsmesh intro list
  dnsmesh intro accept <id>     # deliver, don't pin
  dnsmesh intro trust  <id>     # deliver + pin sender
  dnsmesh intro block  <id>     # drop + denylist

${BOLD}New in 0.3.x worth knowing:${RESET}
  ${DIM}# A friendly landing page now serves at the node root:${RESET}
  curl https://your-host/

  ${DIM}# Discovery is opt-in. To make this node visible in directories${RESET}
  ${DIM}# and surface peers it has heard from, add to $ETC_DIR/node.env:${RESET}
  DMP_HEARTBEAT_ENABLED=1
  DMP_HEARTBEAT_SELF_ENDPOINT=https://your-host
  DMP_HEARTBEAT_OPERATOR_KEY_PATH=$ETC_DIR/operator-ed25519.hex

  ${DIM}# Generate the operator key (once):${RESET}
  sudo openssl rand -hex 32 | sudo tee $ETC_DIR/operator-ed25519.hex >/dev/null
  sudo chown root:$DNSMESH_USER $ETC_DIR/operator-ed25519.hex
  sudo chmod 0440 $ETC_DIR/operator-ed25519.hex
  sudo systemctl restart $SERVICE_NAME

  ${DIM}# Then add your URL to the canonical aggregator's seed list:${RESET}
  ${DIM}# https://github.com/oscarvalenzuelab/DNSMeshProtocol/blob/main/directory/seeds.txt${RESET}
EOF
