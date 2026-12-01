# upkeep

A dashboard for the machines of a small network: what needs updating, which backups failed,
and the few routine fixes that follow, done from the same page.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img alt="The overview: the numbers, what needs attention, and every system in one table" src="docs/images/overview-light.png">
</picture>

- **What needs attention, on one page.** Pending operating system packages and security
  updates, a reboot that waits, container images with something newer in the registry,
  firmware and app updates of appliances, backups that failed or did not run, and machines
  that stopped reporting.
- **A few manual actions.** With a login (password and TOTP), a system's page can restart a
  unit or a container, pull and recreate a container, install OS updates or reboot. Each
  machine says which of these it allows, and there is no action that runs a command of the
  hub's choosing.
- **A few integrations.** Debian, Ubuntu, Fedora, Alpine and FreeBSD packages; Docker and
  Podman containers, checked against Docker Hub, ghcr.io, lscr.io and quay.io; restic and
  systemd backups; OPNsense and Home Assistant through their own APIs; a digest mail; a feed
  for the [MorphGate](https://morphgate.com) SSH client.

It is not monitoring: no graphs, no alerts by the minute. Nor does it replace the machines'
own updates: they keep updating themselves, and upkeep shows whether they did and lets you
nudge them.

It is one static binary with two roles (and `upkeep-agent`, the agent alone at half the size,
for the machines that only report):

- `upkeep agent` runs on a machine and pushes a report to the server every 15 minutes. It
  only looks: it needs no root, refreshes nothing and changes nothing, unless `[actions]` in
  its own configuration says what the hub may ask of it (see [Actions](docs/actions.md)).
- `upkeep server` stores the latest report of every system, asks appliances through their own
  APIs (OPNsense, Home Assistant), asks the container registries about the images in use,
  serves the dashboard and sends a digest mail.

So a system gets onto the dashboard in one of two ways, and both give the same rows: an
**agent** installed on it, or a **connector** in the server's configuration that asks the
system's API with nothing installed there. An agent can also run a connector locally, for an
appliance the server cannot reach.

## Demo

```sh
scripts/build.sh                        # needs Go 1.27; puts the binaries into dist/
dist/upkeep-linux-amd64 server -demo    # made-up systems on http://127.0.0.1:8484
```

The demo has no login and no actions; those need a server with users (see
[Signing in](docs/signing-in.md)).

**Set it up**

- [Getting started](docs/getting-started.md): a server and one agent, from nothing
- [Self-hosting](docs/self-hosting.md): the server under Podman, agents on systemd, FreeBSD,
  OPNsense and Home Assistant OS
- [Hosting the server on Vallic Cloud](docs/vallic-cloud.md), for machines on the internet
- [Configuration](docs/configuration.md): every setting is in the example files

**What it does**

- [What the agent looks at](docs/collectors.md): packages, reboots, containers, backups, and
  what each needs
- [The dashboard and the API](docs/dashboard.md), and the map
- [Signing in](docs/signing-in.md): users with a password and TOTP, or basic auth
- [Actions](docs/actions.md): restart, recreate, OS updates and reboot from the dashboard

**Connect it**

- [Integrations](docs/integrations.md): OPNsense, Home Assistant, container registries, the
  digest mail, MorphGate

**Reference**

- [Before relying on it](docs/security.md): what to know about tokens, sockets and keys
- [Development](docs/development.md): tests and the code by directory

**License**

MIT: see [LICENSE](LICENSE). The Vallic name and logo aren't covered by it.

---

> <picture>
>   <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-vallic-reversed.svg">
>   <img src="docs/images/logo-vallic.svg" alt="Vallic" height="32">
> </picture>
>
> **Vallic Cloud hosting: Made for this server.** upkeep comes with a `vallic.yaml`: push it, and the server runs behind TLS, with only the addresses you list let in.
>
> [See Vallic Cloud](https://vallic.com/cloud) · [Prices](https://vallic.com/cloud/pricing)
