[← upkeep](../README.md)

# What the agent looks at

The agent runs these on every report. Each can be switched off in `agent.toml`; one that
fails shows on the dashboard as a problem of that system, it does not hide.

| Collector | What it reports | What it reads or runs | What it needs |
|---|---|---|---|
| host | operating system, version, kernel, architecture, and on Linux when the machine started (in a container, when the container did) | `/etc/os-release`, `/etc/debian_version`, `/proc/sys/kernel/osrelease` (`uname -r` on FreeBSD), `/proc/stat`, `/proc/1/stat` | nothing |
| network | the addresses of its interfaces (not of container bridges), the one it reaches the server from, the ports an SSH server listens on and its public host keys | the interfaces (netlink), `/etc/ssh/sshd_config` and what it includes, the `.pub` file of each `HostKey` (else `/etc/ssh/ssh_host_*_key.pub`), `/proc/net/tcp` and `tcp6` | `AF_NETLINK` allowed to the unit |
| packages (apt) | pending upgrades, which are security updates, held and kept-back packages, reboot flag, age of the lists | `apt-get -s dist-upgrade` (a simulation, no lock), `/var/lib/apt/lists`, `/run/reboot-required` | any user; the machine's own `apt-daily.timer` to refresh the lists |
| packages (dnf) | the same, security through `--security` | `dnf check-upgrade` from root's cache only, `rpm -qa` | any user; `dnf-makecache.timer`; a writable temporary directory |
| packages (apk) | pending upgrades | `apk --no-network version` | any user; an index from `apk update` |
| packages (pkg) | pending upgrades, vulnerable ones as security | `pkg upgrade -n -U`, `pkg audit -q`, `freebsd-version -kr` | any user |
| reboot | a newer kernel on disk than the one running | `/boot/vmlinuz-*`, else `/lib/modules` | nothing |
| containers | running containers of Podman or Docker: image as configured, the digests it runs, the ports it publishes | the runtime's API socket (`GET` only) | access to the socket, which is the same as being root: [how it is given](../deploy/systemd/README.md#containers-how-access-to-podman-is-given) |
| backups (systemd) | whether the last run of a backup unit worked, and when one last did | `systemctl show <unit>` | any user; a state directory to remember the last success (`StateDirectory=` in the unit) |
| backups (file) | the newest file in a place where backups appear | the directory | read access to it |
| backups (restic) | the newest snapshot of a repository | `restic snapshots --latest 1 --no-lock` | restic, and read access to the repository's password |
| homeassistant | every update entity (Core, OS, apps, device firmware), the automatic backup | `GET /api/config`, `GET /api/states` | a long-lived access token, or the Supervisor's inside an app |
| opnsense | firmware, plugins, pending packages, the time of the firewall's last check | `GET /api/core/firmware/status` | an API key of a user with "System: Firmware" |

With no backup configured, a unit called `restic-backup.service` is reported when the machine
has one. The last two run on the server as connectors (`[[homeassistant]]`, `[[opnsense]]` in
`server.toml`), or in an agent as `[homeassistant]` and `[opnsense]`: see
[Integrations](integrations.md), which also says what the server does with the images.
