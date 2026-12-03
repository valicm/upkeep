[← upkeep](../README.md)

# Before relying on it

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
  what it allows, and so can whoever can write to the hub's database: the hub signs the actions
  that wait there. Keep both as you keep the hub itself, and give agents a new key in `keys`
  before retiring the old one.
- **The server only knows systems that reported once.** An agent that was never set up right
  is not on the dashboard at all; check for `report sent` in its log after installing.
- **An OPNsense API key can do more than read.** OPNsense has one privilege for the whole
  firmware API.
