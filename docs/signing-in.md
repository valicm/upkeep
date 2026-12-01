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
works once. After five failed sign-ins for a name or from an address in 15 minutes, the next
waits a minute, then twice as long each time, up to an hour. Sessions end after 12 hours
unused and after 7 days at most. Every sign-in, failure and action is in `/activity`. Behind a
reverse proxy, name it in `trusted_proxies` so that the log and the limit see the visitor's
address, not the proxy's.
