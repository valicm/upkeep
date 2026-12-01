[← upkeep](../README.md)

# Development

```sh
go vet ./... && go test -race ./...
go test -tags e2e -count=1 -v -timeout 20m ./internal/e2e    # the real binary, end to end
```

The end-to-end test starts `upkeep server` as a process, lets real agents report to it (this
machine, and with Podman a Debian container), and puts stand-ins in place of the appliances
and the registries; see [internal/e2e/doc.go](../internal/e2e/doc.go). `UPKEEP_E2E_LIVE=1` adds
one look at the real registries.

Two commands are built from it: `cmd/upkeep` (agent and server) and `cmd/upkeep-agent` (the
agent and `os-update` only). A test there fails when the agent build links anything only the
server needs, such as SQLite or the dashboard.

The code, by directory: `internal/agent` and `internal/collect/*` (the agent and what it
looks at), `internal/connect/*` (appliances), `internal/registry` (what is newer),
`internal/server`, `internal/store`, `internal/model` (what counts as a finding),
`internal/web` (the dashboard), `internal/notify` (the mail), `internal/report` (the format
every source speaks).
