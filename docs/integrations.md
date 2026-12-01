[← upkeep](../README.md)

# Integrations

What upkeep asks besides its own agents. The agent's own collectors (packages, containers,
backups) are in [What the agent looks at](collectors.md).

## OPNsense

Firmware, plugins and pending packages, from `GET /api/core/firmware/status`. The server asks
the firewall itself; nothing is installed there.

```toml
# server.toml
[[opnsense]]
name = "opnsense"
url = "https://opnsense.example.net"
key_file = "/etc/upkeep/opnsense-apikey.txt"    # the apikey.txt OPNsense offers for download
ca_file = "/etc/upkeep/opnsense-ca.pem"         # the firewall's own certificate, when no public CA signed it
```

The API key belongs to a user with the one privilege "System: Firmware". There is no narrower
one, and it also allows updating and rebooting, so keep the file to upkeep alone. The firewall
never looks for updates by itself: `check = true` lets upkeep ask it to, at most every 12
hours. Every setting is in [deploy/server.toml](../deploy/server.toml).

When the server cannot reach the firewall, an agent on it can ask locally instead:
[deploy/opnsense](../deploy/opnsense/README.md).

## Home Assistant

Every update entity (Core, the operating system, apps, device firmware) and the automatic
backup, from `GET /api/states`.

```toml
# server.toml
[[homeassistant]]
name = "homeassistant"
url = "http://homeassistant.example.net:8123"
token_file = "/etc/upkeep/homeassistant-token"  # a long-lived access token (profile page, Security)
```

`ignore_backups = true` when something else backs Home Assistant up. When the server cannot
reach it, a local app can report instead:
[deploy/homeassistant/upkeep-agent](../deploy/homeassistant/upkeep-agent/README.md).

A system that is polled cannot also be reported by an agent under the same name.

## Container registries

The server asks registries itself; agents never do. For every image in use it makes one `HEAD`
request for what the tag points at now, and reads the tag list for newer patch, minor and major
versions, anonymously. Docker Hub, ghcr.io, lscr.io and quay.io answer that for public images.
Images under `localhost/` and images pinned by digest alone are not asked about.

A container that updates itself (Podman's `AutoUpdate=registry`) is marked so, on its row and
in the overview's count.

## Digest mail

The same findings as the dashboard, by mail.

```toml
# server.toml
[mail]
smtp = "mail.example.net:25"          # host:port of the relay
from = "Upkeep <upkeep@example.net>"
to = ["owner@example.net"]
url = "https://upkeep.example.net/"   # the dashboard's address, for the link in the mail
schedule = "daily 07:00"              # or "weekly mon 07:00", or "on change"; the server's local time (TZ)
```

A relay on the LAN needs nothing else. One on the internet needs `starttls = true`, `user` and
`password_file`: upkeep refuses to send a password in the clear. `ca_file` trusts a relay whose
certificate a private CA signed.

## MorphGate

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
