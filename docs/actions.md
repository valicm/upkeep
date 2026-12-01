[← upkeep](../README.md)

# Actions

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/actions-dark.png">
  <img alt="A system's actions: the buttons its agent allows, one action waiting and one done" src="images/actions-light.png">
</picture>

With [`login = "users"`](signing-in.md) and `[actions]` in `server.toml`, a system's page offers what that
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
  [deploy/systemd](../deploy/systemd/README.md#actions).
- **Containers, Docker and Podman alike.** One run by a systemd unit (a Quadlet) is restarted
  through the unit; another through the runtime's API. Recreating pulls the image again and
  recreates it, through Docker Compose (its labels say how) or the container's unit.
- **Weighty actions ask for the code again**: OS updates and a reboot, unless a code was
  entered in the last ten minutes.
- **Machines still update themselves.** An action runs the same thing sooner; a hub that is
  down stops nothing.
