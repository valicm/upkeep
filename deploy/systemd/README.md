# The agent as a systemd service

Four files, for a Debian (or any systemd) machine. Everything below runs as root.

| File | Goes to | What it is |
|---|---|---|
| `upkeep.sysusers` | `/etc/sysusers.d/upkeep.conf` | the user and group `upkeep` |
| `upkeep-agent.service` | `/etc/systemd/system/` | the agent, as that user |
| `upkeep-podman.socket`, `upkeep-podman.service` | `/etc/systemd/system/` | only on machines with rootful Podman: a socket the agent may use |
| `upkeep-os@.service`, `upkeep-reboot.service` | `/etc/systemd/system/` | only with `[actions]`: OS updates and a reboot asked for from the dashboard |

```sh
install -m 0755 upkeep-agent-linux-amd64 /usr/local/bin/upkeep    # or -arm64, -armv7
install -D -m 0644 upkeep.sysusers /etc/sysusers.d/upkeep.conf
systemd-sysusers /etc/sysusers.d/upkeep.conf

install -d -m 0750 -g upkeep /etc/upkeep
install -m 0640 -g upkeep ../agent.toml /etc/upkeep/agent.toml    # then set "server" in it
install -m 0640 -g upkeep /dev/null /etc/upkeep/token             # then put the token into it, one line

install -m 0644 upkeep-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now upkeep-agent.service
journalctl -u upkeep-agent.service -n 20
```

The log says `report sent: ...` once the server took the first report. To update, install the
program and the units of the new release in the same way, then run `systemctl daemon-reload` and
`systemctl restart upkeep-agent`.

To see what the agent would send without sending it, as its own user:

```sh
setpriv --reuid=upkeep --regid=upkeep --clear-groups /usr/local/bin/upkeep agent -config /etc/upkeep/agent.toml -print
```

## What the agent's user can and cannot read

It is an ordinary user without a password, a shell or any capability, and the unit makes the
whole file system read-only for it except `/var/lib/upkeep-agent` and a private `/tmp`.

- **Packages**: apt's simulation, dnf's cache and the reboot flag are readable by every user.
- **Backups**: `systemctl show` of a unit is allowed to every user, so the state of
  `restic-backup.service` is reported without more. A `[[backups.restic]]` job needs the
  repository's password: the agent's user would have to read that file, and by default it
  cannot. Either leave it at the systemd evidence, or give the group `upkeep` read access to
  an environment file on purpose.
- **Token**: `/etc/upkeep/token`, mode 0640, group `upkeep`.

## Containers: how access to Podman is given

Rootful Podman answers on `/run/podman/podman.sock` once `podman.socket` is enabled, but that
directory is `0700 root` (Podman's own tmpfiles.d rule), so a group on that socket would not
help. Instead the agent gets a socket of its own:

```sh
install -m 0644 upkeep-podman.socket upkeep-podman.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now upkeep-podman.socket
```

and in `/etc/upkeep/agent.toml`:

```toml
[containers]
sockets = ["/run/upkeep-podman/podman.sock"]
```

The socket is `/run/upkeep-podman/podman.sock`, owner `root`, group `upkeep`, mode `0660`: the
agent's user is in that group and nobody else is. **This is the one real privilege the agent
has**: Podman's API has no read-only mode, so whoever can open that socket can do everything
rootful Podman can, which is everything root can. The agent only lists and inspects, and the
unit's restrictions apply to the agent's own process, not to what the socket would do for it.
If that is more than a machine should give, set `enabled = false` in `[containers]` instead;
the dashboard then shows no containers for it.

A machine with Podman installed and no socket the agent can find is reported as a problem
("podman is installed but its API socket was not found"), not passed over in silence.

Docker: add the agent's user to the group `docker` (`usermod -aG docker upkeep`), with the
same warning, and the default `/var/run/docker.sock` is found by itself.

## Actions

Only for a machine whose `agent.toml` has `[actions]`: what the hub may ask of it. The agent
keeps running as `upkeep`; what needs root runs in two units of upkeep's, and a polkit rule
lets the agent's user start exactly those and restart exactly the units it lists.

```sh
apt-get install polkitd unattended-upgrades       # polkit decides what a user may ask of systemd
install -m 0644 upkeep-os@.service upkeep-reboot.service /etc/systemd/system/
systemctl daemon-reload
upkeep agent -print-polkit > /etc/polkit-1/rules.d/50-upkeep-agent.rules
systemctl restart upkeep-agent
```

- **Write the rule again** after changing `[actions]`: it lists the units by name. It asks
  the container runtime which unit runs each container in `containers` and `recreate`, so run
  it where the agent's socket is reachable; it says so when it cannot find one.
- **The machine needs a token of its own** on the hub (`[tokens]` in `server.toml`): actions
  are never handed to the shared token.
- **OS updates** run `upkeep os-update security|all` as root: `unattended-upgrade` for security
  updates (so that package is needed for `os = "security"`), or `apt-get dist-upgrade` without
  prompts, keeping changed configuration files, for `os = "all"`; `dnf` on the Fedora family.
  What it prints goes to `/var/log/upkeep/os-<mode>.log` (which it makes itself), to the
  journal, and back to the dashboard. It waits up to ten minutes for another package manager
  at work. A shutdown waits for it for up to 15 minutes. `systemctl stop` is refused, and
  `systemctl kill` ends it wherever it is.
- **A reboot** waits a minute after the agent says it started, and then up to half an hour for
  a package manager at work, or for anybody else who holds a lock against shutdown. After that
  `upkeep-reboot.service` fails, and its journal says who held the lock. Stopping the unit
  calls the reboot off. A machine with a safe-reboot unit of its own (one that waits for
  backups, say) names it in `reboot_unit`. Such a unit should not be `Type=oneshot`: needrestart
  may restart it at the end of `apt`, and then `apt` hangs until it is done.
- **Docker Compose**: recreating a container runs `docker compose pull` and `up -d --no-deps`
  for its service, as the agent's user, so that user needs the `docker` group (as for the
  container rows) and read access to the Compose files.

