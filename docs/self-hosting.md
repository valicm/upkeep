[← upkeep](../README.md)

# Self-hosting

The server is one binary, or one container, with a SQLite database. It speaks plain HTTP: on a
network that is not yours alone, put a reverse proxy with a certificate in front of it (see
[Before relying on it](security.md)). To have it hosted instead, see
[Vallic Cloud](vallic-cloud.md).

## The server under Podman

```sh
scripts/build.sh 0.1.0
podman build -t localhost/upkeep:latest .                  # for this machine's architecture
podman build --platform linux/arm64 -t localhost/upkeep:latest .   # or for another one
```

Move the image to the host if it was built elsewhere (`podman save localhost/upkeep:latest`
there, `podman load` here). On the host, as root:

```sh
mkdir -p /etc/upkeep
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > /etc/upkeep/token
cp deploy/server.toml /etc/upkeep/server.toml              # then edit: appliances, mail
chown -R root:65532 /etc/upkeep && chmod 0750 /etc/upkeep && chmod 0640 /etc/upkeep/*
cp deploy/quadlet/upkeep.container deploy/quadlet/upkeep-data.volume /etc/containers/systemd/
systemctl daemon-reload
systemctl start upkeep.service
```

The container runs as uid 65532 with a read-only file system and no capabilities; its data is
in the volume `upkeep-data`. See the comments in [deploy/quadlet/upkeep.container](../deploy/quadlet/upkeep.container).

## Agents

| Where | How |
|---|---|
| Debian and other systemd machines | [deploy/systemd](../deploy/systemd/README.md): an unprivileged user, a hardened unit, and a Podman socket for it |
| OPNsense, FreeBSD | [deploy/opnsense](../deploy/opnsense/README.md): `install.sh`, an `rc.d` service and OPNsense's boot hook. Usually not needed: the server can ask the firewall itself |
| Home Assistant OS | [deploy/homeassistant/upkeep-agent](../deploy/homeassistant/upkeep-agent/README.md): a local app. Usually not needed either |
