[← upkeep](../README.md)

# Configuration

Both example files show every setting with its default and what it is for, and the tests
load them, so they cannot go out of date: [deploy/server.toml](../deploy/server.toml) and
[deploy/agent.toml](../deploy/agent.toml). A setting upkeep does not know is an error. Secrets are
never in a configuration file; the files name the files that hold them.
