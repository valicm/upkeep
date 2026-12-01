[← upkeep](../README.md)

# Hosting the server on Vallic Cloud

A server for machines on the internet, such as a few VPS that no platform manages, has to be
reachable from all of them. On Vallic Cloud it runs as a Go project: `vallic.yaml` in this
repository is the whole deployment. The platform builds the binary from the pushed commit,
starts it on `PORT` and ends TLS in front of it.

`deploy/vallic/start.sh` turns the environment's variables into the files the server reads,
in the private directory, which outlives a release, and writes `server.toml` next to them.
The database lives there too. Every start writes them again, so a changed variable takes effect
with the next deploy or restart.

1. **Create the project** in the console as a Go project, connect a fork of this repository,
   and choose the branch.
2. **Make the action key**, if the dashboard is to send [actions](actions.md), on your own
   computer:

   ```sh
   upkeep server keygen action-key    # prints the public key for the agents' [actions] keys
   ```

3. **Set the variables**, marked secret where they are:

   | Variable | What it is |
   |---|---|
   | `UPKEEP_TOKEN` | required: the shared token, for the API and any system without its own |
   | `UPKEEP_SYSTEM_TOKENS` | `name=token` pairs separated by spaces, one per system; a system needs its own for actions |
   | `UPKEEP_ACTION_KEY` | the content of `action-key`: actions are on |
   | `UPKEEP_DASHBOARD_USER`, `UPKEEP_DASHBOARD_PASSWORD` | basic auth instead of users; without them people [sign in](signing-in.md) with a password and a TOTP code |
   | `UPKEEP_TRUSTED_PROXIES` | the proxies in front; default: private addresses, which is where the platform's proxy connects from |
   | `UPKEEP_URL` | the dashboard's address, for the link in the mail |
   | `UPKEEP_SMTP`, `UPKEEP_MAIL_FROM`, `UPKEEP_MAIL_TO` | the [digest mail](integrations.md#digest-mail); without `UPKEEP_SMTP` none is sent |
   | `UPKEEP_SMTP_USER`, `UPKEEP_SMTP_PASSWORD` | a relay that needs a login; STARTTLS is then on |
   | `UPKEEP_MAIL_SCHEDULE` | `daily 07:00` unless set |

4. **Deploy**, then add your domain under *Routing*.
5. **Keep the dashboard to your addresses.** Under *Routing*, *Allowed addresses* lists the
   addresses of the people who use the dashboard and of every machine with an agent. The
   dashboard names every machine it watches and what is out of date on it.
6. **Add the first user**, in a shell on the environment (`vallic ssh production`):

   ```sh
   /var/www/html/current/bin/upkeep server user add \
     -config "$VALLIC_PRIVATE_DIR/upkeep/server.toml" -url https://upkeep.example.net alice
   ```

   It prints a link that works once, for 24 hours.
7. **Point the agents** at `https://upkeep.example.net`, each with its own token from
   `UPKEEP_SYSTEM_TOKENS` and, for actions, the public key in `[actions] keys`.

Appliances the server polls itself ([OPNsense, Home Assistant](integrations.md)) are not
set up by `start.sh`: a server on the internet usually cannot reach them, and their agents can
report instead.

---

> <picture>
>   <source media="(prefers-color-scheme: dark)" srcset="images/logo-vallic-reversed.svg">
>   <img src="images/logo-vallic.svg" alt="Vallic" height="32">
> </picture>
>
> **Vallic Cloud hosting: One push, one running server.** `vallic.yaml` is the whole deployment: the platform builds upkeep, ends TLS in front of it, and lets in only the addresses you list.
>
> [See Vallic Cloud](https://vallic.com/cloud) · [Prices](https://vallic.com/cloud/pricing)
