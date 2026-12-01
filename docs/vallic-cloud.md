[← upkeep](../README.md)

# Hosting the server on Vallic Cloud

A server for machines on the internet, such as a few VPS that no platform manages, has to be
reachable from all of them. On Vallic Cloud it runs as a Go project: `vallic.yaml` in this
repository is the whole deployment. The platform builds the binary from the pushed commit,
starts it on `PORT` and ends TLS in front of it.

`deploy/vallic/start.sh` puts together what the server reads: the secrets you keep as files in
the private directory, which outlives every release, and the environment's variables. It
writes `server.toml` there, next to the database. Everything is read again at every start, so a
change takes effect with the next deploy or restart.

1. **Create the project** in the console as a Go project, connect a fork of this repository,
   and choose the branch.
2. **Make the secrets** on your own computer, in a directory laid out as the private one is:

   ```sh
   mkdir -p ~/upkeep-vallic/upkeep/tokens && cd ~/upkeep-vallic/upkeep && umask 077
   openssl rand -hex 32 > token                    # the shared token, for the API
   for s in vpn-hetzner vpn-waw console-main; do   # every system, by the name its agent reports
     openssl rand -hex 32 > "tokens/$s"
   done
   upkeep server keygen action-key                 # for actions; prints the public key for the agents
   ```

   | File | What it is |
   |---|---|
   | `token` | the shared token: the API (`/api/v1/state`, forgetting a system), and any system without its own |
   | `tokens/<system>` | a system's own token, named after the system; actions need one |
   | `action-key` | the hub's private key: with it, [actions](actions.md) are on |

   Every file is optional, but there must be some token.
3. **Copy them into the private directory.** This adds and overwrites files and removes
   nothing, so the database next to them is safe:

   ```sh
   vallic mount upload production ~/upkeep-vallic --area private
   ```

   Keep `~/upkeep-vallic`: each agent needs its token from it.
4. **Set the variables**, marked secret where they are:

   | Variable | What it is |
   |---|---|
   | `UPKEEP_URL` | the dashboard's address, for the link in the mail |
   | `UPKEEP_SMTP`, `UPKEEP_MAIL_FROM`, `UPKEEP_MAIL_TO` | the [digest mail](integrations.md#digest-mail); without `UPKEEP_SMTP` none is sent |
   | `UPKEEP_SMTP_USER`, `UPKEEP_SMTP_PASSWORD` | a relay that needs a login; STARTTLS is then on |
   | `UPKEEP_MAIL_SCHEDULE` | `daily 07:00` unless set |
   | `UPKEEP_DASHBOARD_USER`, `UPKEEP_DASHBOARD_PASSWORD` | basic auth instead of users, and then no actions; without them people [sign in](signing-in.md) with a password and a TOTP code |
   | `UPKEEP_TRUSTED_PROXIES` | the proxies in front; default: private addresses, which is where the platform's proxy connects from |

   The secrets can be variables instead of files: `UPKEEP_TOKEN`, `UPKEEP_SYSTEM_TOKENS`
   (`name=token` pairs separated by spaces) and `UPKEEP_ACTION_KEY` (the content of
   `action-key`). The same secret as both a file and a variable is an error, so it is always
   clear which one counts.

5. **Deploy**, then add your domain under *Routing*.
6. **Keep the dashboard to your addresses.** Under *Routing*, *Allowed addresses* lists the
   addresses of the people who use the dashboard and of every machine with an agent. The
   dashboard names every machine it watches and what is out of date on it.
7. **Add the first user**, in a shell on the environment (`vallic ssh production`):

   ```sh
   /var/www/html/current/bin/upkeep server user add \
     -config "$VALLIC_PRIVATE_DIR/upkeep/server.toml" -url https://upkeep.example.net alice
   ```

   It prints a link that works once, for 24 hours.
8. **Point the agents** at `https://upkeep.example.net`, each with its own token from
   `tokens/` and, for actions, the public key in `[actions] keys`.

**A new system later:** add its file to `~/upkeep-vallic/upkeep/tokens/`, upload again, and
restart the environment. The server reads its tokens when it starts.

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
