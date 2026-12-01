[← upkeep](../README.md)

# Getting started

From nothing to a server and one agent. To keep them running, see
[Self-hosting](self-hosting.md) or [Vallic Cloud](vallic-cloud.md).

The binaries are `dist/upkeep-linux-amd64`, `-linux-arm64`, `-linux-armv7` and
`-freebsd-amd64`. Copy the one for the machine to `/usr/local/bin/upkeep`. Next to each is
`upkeep-agent-…`, the same agent without the server at half the size: on a machine that only
reports, install that one instead, under the same name `/usr/local/bin/upkeep`.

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
(`data_dir`). To run it for good, use the container: [as a Podman service](self-hosting.md#the-server-under-podman).

**One agent**, on any machine, with the same token in a file:

```sh
upkeep agent -print      # what this machine would report; needs no setup and sends nothing
UPKEEP_SERVER=http://<server>:8484 UPKEEP_TOKEN_FILE=/etc/upkeep/token upkeep agent -once
```

`-once` sends one report and says `report sent: ...`; its exit status tells whether the server
took it. Without `-once` the agent keeps reporting. To run it for good:
[as a systemd service](../deploy/systemd/README.md).
