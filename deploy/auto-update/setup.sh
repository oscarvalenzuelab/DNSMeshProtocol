#!/usr/bin/env bash
# Let this dnsmesh node update itself from signed releases.
#
#   curl -fsSL https://raw.githubusercontent.com/oscarvalenzuelab/DNSMeshProtocol/main/deploy/auto-update/setup.sh \
#       | sudo bash
#
#   --delay-hours N   wait N hours after a release (24 when not given)
#   --remove          stop updating. The node keeps running as it is.
#
# Safe to run again. It works for a node installed with
# deploy/native-ubuntu/install.sh and for one installed with
# deploy/digitalocean/quickstart.sh. It does not restart the node.

set -euo pipefail

INSTALL_DIR=/opt/dnsmesh
PROGRAM=/usr/local/sbin/dnsmesh-node-update
REPO="${DNSMESH_REPO:-oscarvalenzuelab/DNSMeshProtocol}"
BRANCH="${DNSMESH_BRANCH:-main}"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/${BRANCH}/deploy/auto-update"
UNIT_FILES="dnsmesh-node-update.service dnsmesh-node-update.timer dnsmesh-node-update-restore.service dnsmesh-node-update-recover.service"

# Replace a file in one step, so a power cut leaves the old one or the new one.
put() {
    install -o root -g root -m "$3" "$1" "$2.new"
    mv -f "$2.new" "$2"
}

step() { printf '==> %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

DELAY="" REMOVE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --delay-hours)
            [[ "${2:-}" =~ ^[0-9]+$ ]] || die "--delay-hours needs a number"
            DELAY="$2"; shift ;;
        --remove) REMOVE=1 ;;
        *) die "unknown option $1" ;;
    esac
    shift
done

[[ $EUID -eq 0 ]] || die "this script needs root (run via sudo)"

# The last run may have stopped between the two moves further down.
if [[ ! -e "$INSTALL_DIR/venv" && -L "$INSTALL_DIR/.venv.new" ]]; then
    mv -T "$INSTALL_DIR/.venv.new" "$INSTALL_DIR/venv"
fi

if [[ -f /etc/systemd/system/dnsmesh-node.service && -e "$INSTALL_DIR/venv" ]]; then
    KIND=native CONF_DIR=/etc/dnsmesh
elif [[ -f "$INSTALL_DIR/compose.yml" && -f "$INSTALL_DIR/.env" ]]; then
    KIND=docker CONF_DIR="$INSTALL_DIR"
else
    die "no dnsmesh node found in $INSTALL_DIR"
fi
CONF="$CONF_DIR/update.conf"

compose() {
    docker compose --env-file "$INSTALL_DIR/.env" -f "$INSTALL_DIR/compose.yml" "$@"
}

mkdir -p -m 0700 /var/lib/dnsmesh-update
exec 9>>/var/lib/dnsmesh-update/lock
flock -n 9 || die "an update is running. Try again in a few minutes."

if [[ $REMOVE -eq 1 ]]; then
    step "Turning updates off"
    [[ ! -e /var/lib/dnsmesh-update/in-progress.json ]] \
        || die "an update is in progress. Run '$PROGRAM --config $CONF' first."
    systemctl disable --now dnsmesh-node-update.timer 2>/dev/null || true
    systemctl disable dnsmesh-node-update-restore.service \
        dnsmesh-node-update-recover.service 2>/dev/null || true
    if [[ $KIND = docker ]] && grep -q '^DMP_IMAGE=' "$INSTALL_DIR/.env"; then
        # Without DMP_IMAGE, compose.yml asks for a tag such as latest. Point
        # it at what runs now, or the next start could bring an old one back.
        image=$(sed -n 's/^DMP_IMAGE=//p' "$INSTALL_DIR/.env")
        sed '/^DMP_IMAGE=/d' "$INSTALL_DIR/.env" > "$INSTALL_DIR/.env.new"
        tag=$(docker compose --env-file "$INSTALL_DIR/.env.new" \
            -f "$INSTALL_DIR/compose.yml" config --images | grep dnsmesh-node | head -n1)
        docker tag "$image" "$tag"
        chmod --reference="$INSTALL_DIR/.env" "$INSTALL_DIR/.env.new"
        chown --reference="$INSTALL_DIR/.env" "$INSTALL_DIR/.env.new"
        mv -f "$INSTALL_DIR/.env.new" "$INSTALL_DIR/.env"
    fi
    if [[ $KIND = docker ]]; then
        rm -f /opt/dnsmesh/update.conf /opt/dnsmesh/update-keys
    else
        rm -f /etc/dnsmesh/update.conf /etc/dnsmesh/update-keys
    fi
    # state.json stays, so turning updates on again does not forget which
    # releases were withdrawn or did not work here.
    rm -rf /var/lib/dnsmesh-update/backup
    rm -f /etc/systemd/system/dnsmesh-node-update.service \
        /etc/systemd/system/dnsmesh-node-update.timer \
        /etc/systemd/system/dnsmesh-node-update-restore.service \
        /etc/systemd/system/dnsmesh-node-update-recover.service \
        /usr/local/sbin/dnsmesh-node-update
    systemctl daemon-reload
    step "Done. This node no longer updates itself."
    exit 0
fi

command -v ssh-keygen >/dev/null || die "ssh-keygen is missing: apt-get install openssh-client"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
    || die "Python 3.10 or newer is needed"
if [[ $KIND = native ]]; then
    python3 -c 'import venv, ensurepip' 2>/dev/null \
        || die "python3-venv is missing: apt-get install python3-venv"
    if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
        echo "warning: this Python cannot run the newest dnspython, which fixes" >&2
        echo "         known holes. Ubuntu 24.04 can." >&2
    fi
fi

step "Getting the files"
TMP=$(mktemp -d /tmp/dnsmesh-setup.XXXXXX)
trap 'rm -rf "${TMP:?}"' EXIT
HERE=""
[[ -z "${BASH_SOURCE[0]:-}" ]] || HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
for name in dnsmesh-node-update release-keys $UNIT_FILES; do
    if [[ -n "$HERE" && -f "$HERE/dnsmesh-node-update.timer" ]]; then
        cp "$HERE/$name" "$TMP/$name"
    else
        curl -fsSL "$RAW_BASE/$name" -o "$TMP/$name"
    fi
done
grep -q '^dnsmesh-release ' "$TMP/release-keys" || die "there is no release key yet"

step "Preparing the $KIND install"
if [[ $KIND = native ]]; then
    if [[ ! -L "$INSTALL_DIR/venv" ]]; then
        version=$("$INSTALL_DIR/venv/bin/python" -I -c \
            "import importlib.metadata as m; print(m.version('dnsmesh'))")
        mkdir -p "$INSTALL_DIR/releases"
        target="$INSTALL_DIR/releases/$version"
        [[ ! -e "$target" ]] || die "$target already exists"
        ln -sfn "$target" "$INSTALL_DIR/.venv.new"
        mv "$INSTALL_DIR/venv" "$target"
        mv -T "$INSTALL_DIR/.venv.new" "$INSTALL_DIR/venv"
    fi
else
    if ! grep -q '^DMP_IMAGE=' "$INSTALL_DIR/.env"; then
        container=$(compose ps -q dnsmesh-node)
        [[ -n "$container" ]] || die "the node is not running"
        image=$(docker image inspect \
            -f '{{range .RepoDigests}}{{println .}}{{end}}' \
            "$(docker inspect -f '{{.Image}}' "$container")" \
            | grep dnsmesh-node | head -n1) \
            || die "the node runs an image that did not come from a registry"
        [[ -z "$(tail -c1 "$INSTALL_DIR/.env")" ]] || echo >> "$INSTALL_DIR/.env"
        echo "DMP_IMAGE=$image" >> "$INSTALL_DIR/.env"
    fi
    if ! grep -q 'image:.*DMP_IMAGE:-' "$INSTALL_DIR/compose.yml"; then
        cp -p "$INSTALL_DIR/compose.yml" "$INSTALL_DIR/compose.yml.before-auto-update"
        sed -i -E \
            's#^([[:space:]]*image:[[:space:]]*)([^[:space:]"]*dnsmesh-node[^[:space:]"]*)[[:space:]]*$#\1${DMP_IMAGE:-\2}#' \
            "$INSTALL_DIR/compose.yml"
        grep -q 'image:.*DMP_IMAGE:-' "$INSTALL_DIR/compose.yml" \
            || die "could not find the dnsmesh-node image line in compose.yml"
    fi
fi

# Off until the check below has passed.
if [[ -f "$CONF" ]]; then
    sed 's/^ENABLED=.*/ENABLED=0/' "$CONF" > "$TMP/update.conf"
    [[ -z "$DELAY" ]] || sed -i "s/^DELAY_HOURS=.*/DELAY_HOURS=$DELAY/" "$TMP/update.conf"
else
    {
        echo "ENABLED=0"
        echo "KIND=$KIND"
        echo "# Hours to wait after a release."
        echo "DELAY_HOURS=${DELAY:-24}"
        [[ -z "${DNSMESH_MANIFEST_URL:-}" ]] || echo "MANIFEST_URL=$DNSMESH_MANIFEST_URL"
    } > "$TMP/update.conf"
fi
put "$TMP/update.conf" "$CONF" 0644
put "$TMP/release-keys" "$CONF_DIR/update-keys" 0644
put "$TMP/dnsmesh-node-update" "$PROGRAM" 0755
for unit in $UNIT_FILES; do
    sed "s#@CONFIG@#$CONF#" "$TMP/$unit" > "$TMP/unit"
    put "$TMP/unit" "/etc/systemd/system/$unit" 0644
done
systemctl daemon-reload

step "Checking"
"$PROGRAM" --config "$CONF" --check \
    || die "the check failed, so updates are turned off. Run this again when it is fixed."

systemctl enable dnsmesh-node-update-restore.service \
    dnsmesh-node-update-recover.service 2>/dev/null
systemctl enable --now dnsmesh-node-update.timer 2>/dev/null
sed 's/^ENABLED=.*/ENABLED=1/' "$CONF" > "$TMP/update.conf"
put "$TMP/update.conf" "$CONF" 0644

step "Done. This node now updates itself."
echo "    Last result:  sudo $PROGRAM --config $CONF --status"
echo "    Everything:   journalctl -u 'dnsmesh-node-update*'"
echo "    Settings:     $CONF"
