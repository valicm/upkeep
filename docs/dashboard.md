[← upkeep](../README.md)

# The dashboard and the API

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

## The map

The map adds to what the agents report what `[map]` in `server.toml` names: the user for the
SSH lines, and the names that lead to the systems, as through a reverse proxy; a name with a
`port` is shown next to the container that publishes it. The names are resolved when the page is
built (two seconds at most for all of them) by the server's own resolver; a loopback answer,
such as Debian's `127.0.1.1` line for the server's own name in `/etc/hosts`, is left out. A
container that lives in another container's network is shown with that container. Appliances
polled over their API are shown with their URL. The map lists every address and SSH port: keep
the dashboard on a trusted network, or give it a password with `[dashboard]` (see
[Signing in](signing-in.md)). [MorphGate](integrations.md#morphgate) can take the map as a feed
of SSH hosts.

## Silent systems

A system that has not reported for two hours is shown as silent, and stays until it reports
again or is forgotten:

```sh
curl -X DELETE -H "Authorization: Bearer $(cat /etc/upkeep/token)" http://<server>:8484/api/v1/systems/<name>
```
