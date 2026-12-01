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

It is one static binary with two roles:

- `upkeep agent` runs on a machine and pushes a report to the server every 15 minutes. It
  only looks: it needs no root, refreshes nothing and changes nothing, unless `[actions]` in
  its own configuration says what the hub may ask of it (see [Actions](#actions)).
- `upkeep server` stores the latest report of every system, asks appliances through their own
  APIs (OPNsense, Home Assistant), asks the container registries about the images in use,
  serves the dashboard and sends a digest mail.

So a system gets onto the dashboard in one of two ways, and both give the same rows: an
**agent** installed on it, or a **connector** in the server's configuration that asks the
system's API with nothing installed there. An agent can also run a connector locally, for an
appliance the server cannot reach.

## See it first

```sh
scripts/build.sh                        # needs Go 1.27; puts the binaries into dist/
dist/upkeep-linux-amd64 server -demo    # made-up systems on http://127.0.0.1:8484
```

The demo has no login and no actions; those need a server with users (see
[Signing in](#signing-in)).

## From nothing to a server and one agent

The binaries are `dist/upkeep-linux-amd64`, `-linux-arm64`, `-linux-armv7` and
`-freebsd-amd64`. Copy the one for the machine to `/usr/local/bin/upkeep`.

**The server**, on the machine that is to show the dashboard:

```sh
mkdir -p /etc/upkeep
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > /etc/upkeep/token    # the agents' token
chmod 0640 /etc/upkeep/token
cat > /etc/upkeep/server.toml <<'END'
listen = "0.0.0.0:8484"
token_file = "/etc/upkeep/token"
END
upkeep server
```

The dashboard is at `http://<server>:8484/`. It keeps its data in `/var/lib/upkeep`
(`data_dir`). To run it for good, use the container: [as a Podman service](#the-server-under-podman).

**One agent**, on any machine, with the same token in a file:

```sh
upkeep agent -print      # what this machine would report; needs no setup and sends nothing
UPKEEP_SERVER=http://<server>:8484 UPKEEP_TOKEN_FILE=/etc/upkeep/token upkeep agent -once
```

`-once` sends one report and says `report sent: ...`; its exit status tells whether the server
took it. Without `-once` the agent keeps reporting. To run it for good:
[as a systemd service](deploy/systemd/README.md).

## What each collector needs

The agent runs these on every report. Each can be switched off in `agent.toml`; one that
fails shows on the dashboard as a problem of that system, it does not hide.

| Collector | What it reports | What it reads or runs | What it needs |
|---|---|---|---|
| host | operating system, version, kernel, architecture | `/etc/os-release`, `/etc/debian_version`, `/proc/sys/kernel/osrelease` (`uname -r` on FreeBSD) | nothing |
| network | the addresses of its interfaces (not of container bridges), the one it reaches the server from, the ports an SSH server listens on and its public host keys | the interfaces (netlink), `/etc/ssh/sshd_config` and what it includes, the `.pub` file of each `HostKey` (else `/etc/ssh/ssh_host_*_key.pub`), `/proc/net/tcp` and `tcp6` | `AF_NETLINK` allowed to the unit |
| packages (apt) | pending upgrades, which are security updates, held and kept-back packages, reboot flag, age of the lists | `apt-get -s dist-upgrade` (a simulation, no lock), `/var/lib/apt/lists`, `/run/reboot-required` | any user; the machine's own `apt-daily.timer` to refresh the lists |
| packages (dnf) | the same, security through `--security` | `dnf check-upgrade` from root's cache only, `rpm -qa` | any user; `dnf-makecache.timer`; a writable temporary directory |
| packages (apk) | pending upgrades | `apk --no-network version` | any user; an index from `apk update` |
| packages (pkg) | pending upgrades, vulnerable ones as security | `pkg upgrade -n -U`, `pkg audit -q`, `freebsd-version -kr` | any user |
| reboot | a newer kernel on disk than the one running | `/boot/vmlinuz-*`, else `/lib/modules` | nothing |
| containers | running containers of Podman or Docker: image as configured, the digests it runs, the ports it publishes | the runtime's API socket (`GET` only) | access to the socket, which is the same as being root: [how it is given](deploy/systemd/README.md#containers-how-access-to-podman-is-given) |
| backups (systemd) | whether the last run of a backup unit worked, and when one last did | `systemctl show <unit>` | any user; a state directory to remember the last success (`StateDirectory=` in the unit) |
| backups (file) | the newest file in a place where backups appear | the directory | read access to it |
| backups (restic) | the newest snapshot of a repository | `restic snapshots --latest 1 --no-lock` | restic, and read access to the repository's password |
| homeassistant | every update entity (Core, OS, apps, device firmware), the automatic backup | `GET /api/config`, `GET /api/states` | a long-lived access token, or the Supervisor's inside an app |
| opnsense | firmware, plugins, pending packages, the time of the firewall's last check | `GET /api/core/firmware/status` | an API key of a user with "System: Firmware" |

With no backup configured, a unit called `restic-backup.service` is reported when the machine
has one. The last two run on the server as connectors (`[[homeassistant]]`, `[[opnsense]]` in
`server.toml`), or in an agent as `[homeassistant]` and `[opnsense]`.

The server asks registries itself; agents never do. It makes one `HEAD` request for what a tag
points at now and reads the tag list, anonymously, which Docker Hub, ghcr.io, lscr.io and
quay.io answer for public images. Images under `localhost/` and images pinned by digest alone
are not asked about.

## The dashboard and the API

| Address | What it is |
|---|---|
| `/` | the numbers, what needs attention, every system in one table |
| `/updates` | everything that can be updated, system by system |
| `/backups` | every backup of every system |
| `/map` | how each system is reached: addresses, SSH, names, published ports |
| `/systems/<name>` | all of one system, with its raw report |
| `POST /api/v1/report` | an agent's report, with `Authorization: Bearer <token>` |
| `GET /api/v1/state` | systems, registry answers and findings as JSON, with the shared token |
| `DELETE /api/v1/systems/<name>` | forget a system that no longer exists, with the shared token |
| `GET /api/v1/morphgate` | the map's systems as a [MorphGate feed](https://morphgate.com/docs/cloud-sources), with the feed's own token |
| `GET /api/v1/actions` | the next action for the system whose own token asks, signed; 204 when there is none |
| `POST /api/v1/actions/<id>/result` | what that agent says about the action |
| `/login`, `/enrol/<token>`, `/activity` | with `login = "users"`: signing in, a one-time link to set it up, and the log |
| `GET /healthz` | `ok` |

The map adds to what the agents report what `[map]` in `server.toml` names: the user for the
SSH lines, and the names that lead to the systems, as through a reverse proxy; a name with a
`port` is shown next to the container that publishes it. The names are resolved when the page is
built (two seconds at most for all of them) by the server's own resolver; a loopback answer,
such as Debian's `127.0.1.1` line for the server's own name in `/etc/hosts`, is left out. A
container that lives in another container's network is shown with that container. Appliances
polled over their API are shown with their URL. The map lists every address and SSH port: keep the dashboard on a trusted network,
or give it a password with `[dashboard]`.

### The map in MorphGate

`[morphgate]` in `server.toml` turns the map into a feed for MorphGate, an SSH client: it brings
every system in as a host and keeps it current. Each system becomes one host for every port its
SSH server listens on, at the address the map shows first. With several ports, the lowest is
named after the system and the others `<system> (port <port>)`. A system that reports no
address or no SSH server is left out, and so are the appliances the server polls. A system
that is forgotten leaves the feed, and MorphGate marks its host gone.

A system with a token of its own (`[tokens]`) brings the public host keys its agent read, so
MorphGate checks the server's key on the first connection instead of asking to trust it, and
refuses another one. The other systems come without keys, and MorphGate asks on the first
connection, as for any host: the shared token can report under every name that has no token of
its own, so the keys in such a report could be anyone's. A report kept from before a system got
its token counts until the system's next report replaces it.

```sh
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > /etc/upkeep/morphgate-token
chmod 0640 /etc/upkeep/morphgate-token
cat >> /etc/upkeep/server.toml <<'END'
[morphgate]
token_file = "/etc/upkeep/morphgate-token"
user = "admin"          # the user MorphGate signs in as; [map] ssh_user unless set
END
```

MorphGate reads a feed over `https://` only (plain `http://` just on its own computer), and
upkeep speaks plain HTTP: put a reverse proxy with a certificate in front of it, as for agents
on a network that is not yours. In MorphGate, add a cloud source of the kind feed with the
address `https://<proxy>/api/v1/morphgate` and that token. Every member of the vault holds the
token, so it is one of its own: it opens the feed and nothing else, and the agents' token does
not open the feed. MorphGate refreshes a feed every 15 minutes while a desktop app is unlocked.

A system that has not reported for two hours is shown as silent, and stays until it reports
again or is forgotten:

```sh
curl -X DELETE -H "Authorization: Bearer $(cat /etc/upkeep/token)" http://<server>:8484/api/v1/systems/<name>
```

## Configuration

Both example files show every setting with its default and what it is for, and the tests
load them, so they cannot go out of date: [deploy/server.toml](deploy/server.toml) and
[deploy/agent.toml](deploy/agent.toml). A setting upkeep does not know is an error. Secrets are
never in a configuration file; the files name the files that hold them.

## Deploying

### The server under Podman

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
in the volume `upkeep-data`. See the comments in [deploy/quadlet/upkeep.container](deploy/quadlet/upkeep.container).

### Agents

| Where | How |
|---|---|
| Debian and other systemd machines | [deploy/systemd](deploy/systemd/README.md): an unprivileged user, a hardened unit, and a Podman socket for it |
| OPNsense, FreeBSD | [deploy/opnsense](deploy/opnsense/README.md): `install.sh`, an `rc.d` service and OPNsense's boot hook. Usually not needed: the server can ask the firewall itself |
| Home Assistant OS | [deploy/homeassistant/upkeep-agent](deploy/homeassistant/upkeep-agent/README.md): a local app. Usually not needed either |

## Signing in

`[dashboard]` in `server.toml` says how. `login = "basic"` is one user and password as HTTP
basic auth, enough on a LAN. `login = "users"` is for a dashboard on the internet: people sign
in with a password and a six-digit code from an authenticator app (TOTP), or one of ten recovery
codes. Users are made on the server's machine, never from the web:

```sh
upkeep server user add alice -url https://upkeep.example.net    # prints a link that works once, for 24 hours
upkeep server user reset alice      # a new link; the old password, code and sessions stop working
upkeep server user list
upkeep server user remove alice
```

The link sets the password (at least 12 characters), shows the TOTP secret as a QR code, asks
for a first code and shows the recovery codes once. Passwords are hashed with Argon2id; a code
works once. After five failed sign-ins for a name or from an address in 15 minutes, the next
waits a minute, then twice as long each time, up to an hour. Sessions end after 12 hours
unused and after 7 days at most. Every sign-in, failure and action is in `/activity`. Behind a
reverse proxy, name it in `trusted_proxies` so that the log and the limit see the visitor's
address, not the proxy's.

## Actions

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/actions-dark.png">
  <img alt="A system's actions: the buttons its agent allows, one action waiting and one done" src="docs/images/actions-light.png">
</picture>

With `login = "users"` and `[actions]` in `server.toml`, a system's page offers what that
system's agent allows: restart a unit, restart or recreate a container, install security
updates or all updates, reboot. Nothing else exists: there is no action that runs a command
the hub sends.

- **Each machine decides.** `[actions]` in its `agent.toml` lists the units and containers and
  says whether OS updates and a reboot are allowed. The agent refuses anything else, whatever
  the hub asks. A machine without the table never asks the hub for work.
- **Every action is signed** with the hub's Ed25519 key (`upkeep server keygen <file>`), and
  the agent checks it against the public key in its `[actions] keys`. A proxy that ends TLS in
  front of the hub, or whoever can write to its database, still cannot make an agent run
  anything. An action is good for five minutes and runs once.
- **The agent asks; nothing connects to it.** It asks every 30 seconds, with its system's own
  token (`[tokens]`), never the shared one.
- **The agent stays unprivileged.** OS updates and the reboot run in units upkeep ships
  (`upkeep-os@.service`, `upkeep-reboot.service`), and a polkit rule lets the agent's user
  start those and restart the units it lists, nothing else:
  `upkeep agent -print-polkit > /etc/polkit-1/rules.d/50-upkeep-agent.rules`. See
  [deploy/systemd](deploy/systemd/README.md#actions).
- **Containers, Docker and Podman alike.** One run by a systemd unit (a Quadlet) is restarted
  through the unit; another through the runtime's API. Recreating pulls the image again and
  recreates it, through Docker Compose (its labels say how) or the container's unit.
- **Weighty actions ask for the code again**: OS updates and a reboot, unless a code was
  entered in the last ten minutes.
- **Machines still update themselves.** An action runs the same thing sooner; a hub that is
  down stops nothing.

## What to know before relying on it

- **The server speaks plain HTTP.** Tokens and reports cross the network in the clear. On a
  network that is not yours alone, put a reverse proxy with a certificate in front and give
  agents the `https://` address. The agent warns once when it sends over plain HTTP.
- **The dashboard is open** to whoever reaches the port unless `[dashboard]` sets a password.
  It names every machine and what is out of date on it.
- **The shared token can report any name**, so one agent could overwrite another system's row.
  Give a system a token of its own in `[tokens]` and only that token can report it.
- **Access to a container runtime's socket is root.** The agent only reads from it, apart from
  the container actions `[actions]` allows, but the socket cannot tell. Decide per machine.
- **The hub's action key is what the agents trust.** Whoever has it can ask every agent for
  what it allows. Keep it as you keep the hub itself, and give agents a new key in `keys` before
  retiring the old one.
- **The server only knows systems that reported once.** An agent that was never set up right
  is not on the dashboard at all; check for `report sent` in its log after installing.
- **An OPNsense API key can do more than read.** OPNsense has one privilege for the whole
  firmware API.

## Development

```sh
go vet ./... && go test -race ./...
go test -tags e2e -count=1 -v -timeout 20m ./internal/e2e    # the real binary, end to end
```

The end-to-end test starts `upkeep server` as a process, lets real agents report to it (this
machine, and with Podman a Debian container), and puts stand-ins in place of the appliances
and the registries; see [internal/e2e/doc.go](internal/e2e/doc.go). `UPKEEP_E2E_LIVE=1` adds
one look at the real registries.

The code, by directory: `internal/agent` and `internal/collect/*` (the agent and what it
looks at), `internal/connect/*` (appliances), `internal/registry` (what is newer),
`internal/server`, `internal/store`, `internal/model` (what counts as a finding),
`internal/web` (the dashboard), `internal/notify` (the mail), `internal/report` (the format
every source speaks).
