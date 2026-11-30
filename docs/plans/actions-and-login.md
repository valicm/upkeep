# Actions and a login with two-factor

Status: built, 2026-11-30, and tested in the code only: not yet run against a real hub,
agent, polkit or package manager. Where the build differs from the plan below:

- A button leads to a confirmation page that says what will run, and asks for the TOTP code
  there when the action needs it. There is no separate step-up page and no JavaScript.
- An action is signed when the agent picks it up, not when it is asked for.
- The login is one form: user, password and code together.

Today upkeep only looks. The agent needs no root and changes nothing, and the dashboard is
behind one basic-auth password at most. This plan adds two things, in this order:

1. **A login with two-factor** (TOTP), because nothing that can restart services should sit
   behind basic auth.
2. **Actions**: from the dashboard, restart a unit or a container, install OS updates, or
   reboot a machine.

They are meant for a hub that watches machines on the internet, such as one run on a hosting
platform for infrastructure that no platform manages. A homelab hub on a LAN can keep using
basic auth and no actions; nothing changes for it unless its configuration asks.

## What stays the same

- **Updates still run by themselves.** Every machine keeps its own timers (unattended-upgrades,
  `podman-auto-update`, its reboot window). An action runs the same thing sooner; it never
  replaces the schedule. A hub that is down stops no machine from updating.
- **The agent still only looks unless its own configuration says otherwise.** A machine
  without `[actions]` in `agent.toml` never asks the hub for work, and nothing it is sent is
  ever run.
- **Nothing listens on the machines.** The agent asks the hub for work, as it sends reports;
  the hub never connects to an agent.
- **Agents' tokens.** Reports keep their bearer tokens. Actions need a system's token of its
  own (`[tokens]`), never the shared one.

## 1. Login

### Users

Users live in the database, not the configuration file. They are managed on the command line
of the machine running the server, so nobody can make themselves an account from the web:

```sh
upkeep server user add alice        # prints a one-time link to set a password and enrol TOTP
upkeep server user reset alice      # a new one-time link; the old password and TOTP stop working
upkeep server user remove alice
upkeep server user list
```

The link lasts 24 hours and works once. Opening it sets the password, shows the TOTP secret as
a QR code and as text, asks for a first code to prove the app has it, and shows ten recovery
codes once.

### Signing in

1. User name and password. Passwords are hashed with Argon2id (`golang.org/x/crypto`, the Go
   team's module), at least 12 characters.
2. A six-digit TOTP code (RFC 6238: SHA-1, 30 seconds, one step either side for clock drift),
   or one recovery code. A code is accepted once: replaying it in the same window fails.
   Recovery codes are stored hashed and each works once.

The QR code is drawn by `rsc.io/qr`, a small encoder with no dependencies of its own. TOTP
itself is the standard library's HMAC.

### Sessions

- A random 32-byte id in a cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`, with
  only its hash stored on the server. 12 hours idle, 7 days at most.
- Every form carries a per-session token, and every `POST` checks it and the `Origin` header.
- **Step-up for reboot and OS upgrades:** the TOTP code is asked again unless one was entered
  in the last 10 minutes.
- Signing out ends the session on the server. `user reset` ends all of that user's sessions.

### Failed attempts

After 5 failures for a user or from an address in 15 minutes, that user or address waits,
doubling from 1 minute up to an hour. The wait is said on the page, without saying whether
the user exists.

### Configuration

```toml
[dashboard]
login = "users"          # "users", or "basic" (today's user and password_file), or "none"
session_idle = "12h"
session_max = "7d"
```

`basic` stays the default, so an existing hub behaves as before until it is changed. The
server refuses `[actions]` (below) with anything but `login = "users"`.

## 2. Actions

### What there is

| Action | What runs on the machine | Asks for TOTP again |
|---|---|---|
| `restart-unit <unit>` | `systemctl restart <unit>`: a service or a Quadlet | no |
| `restart-container <name>` | through its unit when it has one (Podman's `PODMAN_SYSTEMD_UNIT` label), otherwise the runtime's restart | no |
| `recreate-container <name>` | pull the image again and recreate the container; **off by default**, as most containers are deployed from git | no |
| `os-security` | security updates only: `unattended-upgrade`, `dnf upgrade --security -y` | yes |
| `os-upgrade` | every pending package, without prompts and keeping changed config files (`--force-confdef --force-confold`) | yes |
| `reboot` | the machine's own safe-reboot unit when it names one, otherwise `systemctl reboot` a minute later | yes |

There is no action that runs a command given by the hub, and none is planned.

Not in the first version: FreeBSD, OPNsense and Home Assistant. They keep reporting as today.

### Each machine says what it allows

```toml
# agent.toml
[actions]
# The hub's public key(s). An action signed by anything else is refused.
keys = ["ed25519:3m9...base64..."]
units = ["frps.service", "caddy.service", "wg-easy.service"]
containers = ["wg-easy"]
recreate = []                 # container names allowed to be pulled and recreated
os = "all"                    # "off", "security" or "all"
reboot = true
reboot_unit = ""              # e.g. "homelab-reboot.service", which checks it is safe first
```

The agent puts this list in its report. The hub shows a button only for what the machine
allows, and an action the machine does not allow is refused by the agent even if the hub asks.

A machine that must never take orders from this hub, such as an outside monitor of the
platform the hub runs on, simply has no `[actions]` table.

### The agent stays unprivileged

The agent keeps running as its own user. What needs root runs as systemd units that upkeep
ships, which the agent may start:

- `upkeep-os@security.service` and `upkeep-os@all.service`: one run of the package manager,
  with its output in the journal.
- `upkeep-reboot.service`: `systemctl reboot` after a minute, so the result is reported first.

A polkit rule lets the agent's user start exactly these units and restart exactly the units in
`[actions] units`, nothing else. `upkeep agent -print-polkit` prints that rule from
`agent.toml`, so the two cannot drift.

Restarting a container without a unit goes through the runtime socket the agent already reads.
That socket is as good as root, so on such a machine the protection is the agent's own checks
and the list in `agent.toml`, not the agent's lack of privilege.

### Delivery

1. A signed-in user presses a button, confirms, and gives a TOTP code where the action needs one.
2. The hub stores the action and signs it with its Ed25519 key: id, system, action, target,
   issued, expires (5 minutes later), user.
3. The agent asks `GET /api/v1/actions` every 30 seconds with its own token. It gets at most
   one action at a time for its own system.
4. The agent checks that the signature is good, that the system is itself, that the action has
   not expired, that it has not seen the id before (it keeps the ids it ran in its state
   directory), and that `[actions]` allows it. Anything that fails is reported as refused.
5. It runs the action and sends `POST /api/v1/actions/<id>/result`: refused, failed or done,
   when it started and finished, the exit status, and the last 4 KB of the unit's journal.
6. The hub shows the result on the system's page and on `/activity`.

A reboot is reported as started, and confirmed by the next report's boot time.

**Why signed, when the connection is HTTPS already:** on a hosting platform the TLS is ended by
the platform's proxy in front of the hub. The signature means that proxy, or anything that can
write to the hub's database, still cannot make an agent run something. It does not protect
against someone who has the hub's private key; that is the hub itself.

The key is a file named in `server.toml` (`[actions] key_file`), made with
`upkeep server keygen`. `keys` in `agent.toml` is a list, so a new key can be added to every
agent before the old one is retired.

### Limits

- One action per system at a time. A second one waits behind it, and can be cancelled until
  the agent has picked it up.
- At most 10 actions per system per hour.
- An action that is not picked up within 5 minutes expires and is shown as such.

### What is recorded

Every sign-in, failed sign-in, user change and action, with who, from which address and when,
in the database. `/activity` shows it, newest first. It is kept for a year.

## 3. Running the hub on Vallic Cloud

`vallic.yaml` at the root of this repository deploys the server as a Go project.
`deploy/vallic/start.sh` turns the environment's variables into the files the server reads,
under the private directory, writes `server.toml` next to them, and starts the server on
`PORT`. The database lives in the same private directory, so it outlives a release.

Variables, set in the console:

| Variable | What it is |
|---|---|
| `UPKEEP_TOKEN` | the shared token: the API and any system without its own |
| `UPKEEP_SYSTEM_TOKENS` | `name=token` pairs separated by spaces, one per system |
| `UPKEEP_DASHBOARD_USER`, `UPKEEP_DASHBOARD_PASSWORD` | basic auth instead of users; without them the login is users with TOTP |
| `UPKEEP_ACTION_KEY` | the hub's private key, from `upkeep server keygen`: actions are on |
| `UPKEEP_TRUSTED_PROXIES` | the proxies in front; default: private addresses, where the platform's proxy connects from |
| `UPKEEP_URL` | the dashboard's address, for the mail |
| `UPKEEP_SMTP`, `UPKEEP_SMTP_USER`, `UPKEEP_SMTP_PASSWORD`, `UPKEEP_MAIL_FROM`, `UPKEEP_MAIL_TO` | the digest mail; without `UPKEEP_SMTP` none is sent |
| `UPKEEP_MAIL_SCHEDULE` | `daily 07:00` unless set |

On the environment's Routing tab, **Allowed addresses** lists the addresses of the people who
use the dashboard and of every machine with an agent. They are all fixed, which is what makes
that list possible; a machine whose address changes needs it changed too.

## Order of work

1. **The hub, read-only:** `vallic.yaml`, behind basic auth and the address list. Agents report.
2. **Login:** users, TOTP, sessions, step-up, the activity log. Basic auth stays available.
3. **Actions:** the agent's `[actions]`, the signed queue, the shipped units and polkit rule,
   the buttons.
4. The README's promise changes from "the agent changes nothing" to "the agent changes nothing
   unless `[actions]` says what it may do".

## Open questions

- Should a user have a role, such as "can see" and "can act", or is every user an operator?
  The first version assumes every user can act.
- Passkeys (WebAuthn) as well as TOTP, later.
- Whether `/activity` should also go out in the digest mail.
