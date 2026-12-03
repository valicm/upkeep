[← upkeep](../README.md)

# Signing in

`[dashboard]` in `server.toml` says how. `login = "basic"` is one user and password as HTTP
basic auth, enough on a LAN. `login = "users"` is for a dashboard on the internet: people sign
in with a password and a six-digit code from an authenticator app (TOTP), or one of ten recovery
codes. Users are made on the server's machine, never from the web:

```sh
upkeep server user add -url https://upkeep.example.net alice    # prints a link that works once, for 24 hours
upkeep server user reset alice      # a new link; the old password, code and sessions stop working
upkeep server user list
upkeep server user remove alice
```

The flags go before the name. Without `-url`, the link uses `[mail] url`.

The link sets the password (at least 12 characters), shows the TOTP secret as a QR code, asks
for a first code and shows the recovery codes once. Passwords are hashed with Argon2id; a code
works once. Sessions end after 12 hours unused, after 7 days at most, and after five wrong codes
in a row for an update or a reboot. `/activity` shows the last 50 actions and the last 200
sign-ins, failures and requests.

After five failed sign-ins for a name or from an address, the next waits a minute, then twice as
long each time, up to an hour. A right one from the same place, or a day without any, starts the
count again. Failures elsewhere do not keep users out at an address they signed in from, or used
a link at, in the last 30 days. An IPv6 address counts as its whole /64 network.

Behind a reverse proxy, name it in `trusted_proxies`. Without that everybody counts as the
proxy's one address, and five failed sign-ins by anybody keep everybody out.
