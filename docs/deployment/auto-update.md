---
title: Automatic updates
layout: default
parent: Deployment
nav_order: 9
---

# Automatic updates

A node can install new releases by itself. It only installs a release that is
signed with the project's release key, and it goes back to the old version when
the new one does not work. This works for nodes made with the
[native]({{ site.baseurl }}/deployment/native-ubuntu) and the
[DigitalOcean]({{ site.baseurl }}/deployment/digitalocean) scripts, not for a
[cluster]({{ site.baseurl }}/deployment/cluster).

## Turn it on

```bash
curl -fsSL https://raw.githubusercontent.com/oscarvalenzuelab/DNSMeshProtocol/main/deploy/auto-update/setup.sh \
    | sudo bash
```

Your node keeps running while this happens. From then on it looks for a release
every hour, and installs it a day after it came out. To wait for another number
of hours, add `-s -- --delay-hours 48` after `bash`.

## What an update does

The new version is downloaded and checked first, while the old one keeps
running. Then the node stops for a moment, its databases are copied, and the new
version starts. If it does not stay healthy for two minutes, the old version
comes back. That version is not tried again on this node, but the next one is.

It updates dnsmesh and the Python packages it needs. It does not update Ubuntu,
Docker, Caddy, `compose.yml`, the systemd units or your settings.

## Commands

In these, use `--config /opt/dnsmesh/update.conf` for a Docker node.

```bash
# What happened last
sudo dnsmesh-node-update --config /etc/dnsmesh/update.conf --status
# What the next run would do
sudo dnsmesh-node-update --config /etc/dnsmesh/update.conf --check
# Install a release now, without waiting a day
sudo dnsmesh-node-update --config /etc/dnsmesh/update.conf --now
# Try a version again that did not work here
sudo dnsmesh-node-update --config /etc/dnsmesh/update.conf --retry
# The whole story
journalctl -u 'dnsmesh-node-update*'
```

`upgrade.sh` does the same as `--now` on such a node. Do not use
`pip install -U` or `docker compose pull` there.

## If it says the node needs a person

Neither version works on this node. The databases from before the update are in
`/var/lib/dnsmesh-update/backup`, and stay there until the next update. The
updater will try to start the node every hour, but it leaves your data alone.
Once the node works again, it carries on by itself.

## Turn it off

Set `ENABLED=0` in `update.conf`, or remove it completely:

```bash
curl -fsSL https://raw.githubusercontent.com/oscarvalenzuelab/DNSMeshProtocol/main/deploy/auto-update/setup.sh \
    | sudo bash -s -- --remove
```
