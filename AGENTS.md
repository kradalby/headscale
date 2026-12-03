# AGENTS.md

Headscale is an open-source Tailscale control server in Go. This file holds
what the code cannot tell you. Directories with their own rules carry a nested
`AGENTS.md`: `hscontrol/db/` (migrations), `integration/`, `tools/bump/`
(version pins), `.github/` (Actions lock).

## Commands

```bash
nix develop                  # pinned toolchain (Go, golangci-lint, prek)
make dev                     # fmt + lint + test + build
make test                    # CGO_ENABLED=1 go test -race ./...
make test-options CAPABILITY_SOURCES=false FILTER_CHUNKS=true   # either policy option off
make fmt                     # format Go, docs, Nix and config files
make lint                    # golangci-lint
make generate                # go generate ./... + API clients in gen/
go test ./hscontrol/state -run 'TestName$'
nix build -L .#checks.x86_64-linux.gorace   # CI race check

go run ./cmd/hi doctor       # integration tests: read cmd/hi/README.md first
go run ./cmd/hi run "TestName"
```

The dev shell exports `CGO_ENABLED=0`; `-race` needs cgo.

Read `cmd/hi/README.md` in full before any `hi` command. Never guess flags.

## Pre-commit

`prek install` once in the dev shell; hooks match CI (treefmt, mdformat,
zizmor, `golangci-lint --new-from-rev=HEAD~1`, vendor hash). Never skip them
(`--no-verify`, `SKIP=`).

## Rules that are not visible in the code

- **Tags XOR user ownership.** A node is tagged or user-owned, never both.
  `node.IsTagged()` (`hscontrol/types/node.go`) is authoritative: a tagged node
  has no `UserID`; who registered a node is `CreatedByUserID`, which says
  nothing of its owner.
  `node.IsTagged()` (`hscontrol/types/node.go`) is authoritative. `State`
  clears `UserID` when a node becomes tagged, and who created it is its auth
  key's `UserID`; fixtures and hand-built nodes can still carry both.

  ```go
  if node.UserID().Valid() { /* assume user-owned */ }       // WRONG
  if node.UserID().Valid() && !node.IsTagged() { /* ok */ }  // correct
  ```

  Tagged nodes appear to clients as the `TaggedDevices` user
  (`hscontrol/types/users.go`). Ownership checks live in
  `validateNodeOwnership()` (`hscontrol/state/tags.go`).

- **Cross-subsystem work goes through `State`** (`hscontrol/state/state.go`),
  not the database directly. The world (`hscontrol/state/world.go`) is a
  `graph.Graph`: nodes, users, policy source, DERP map and DNS view are inputs,
  everything served is derived, and every read takes one immutable `Snapshot`.
  Node writes go through `world.update`.

- **Cost follows what changed, not tailnet size.** A commit and the sessions
  it wakes are the hot path. Measure before changing `world.go`, `mapper/` or
  the policy pipeline: `BenchmarkScalingWrites`, `BenchmarkFirstMapShapes` and
  `BenchmarkFirstMap` (`hscontrol/mapper`), `BenchmarkWorldEndpointWrite`
  (`hscontrol/state`).

- **Packet filters, peers, routes and via never come from the policy
  compile.** They are derived cells; the compile serves SSH, node attributes,
  tag owners, auto-approvers and DERP.

- **`hscontrol/policy/v2/fallback.go` alone decides** whether a source goes as
  a capability or as addresses, and how a session is sent its filter. Its
  `TODO(capsrc/<reason>)` lines are matched byte-exact by
  `TestFallbackReasonsComplete`: do not reword them.

- **`hscontrol/policy/v2` is the only policy implementation.**
  `hscontrol/policy/policy.go` is thin wrappers.

- **`types`, `derp`, `dns` and `policy` never import `hscontrol/config`.**

- **Read paths use views.** Response serializers read through
  `NodeView`/`UserView`/`PreAuthKeyView`/`CredentialView`. `AsStruct()` clones
  the record; use it only for DB writes and mutable working copies.
  `grep AsStruct hscontrol/api` must come back empty.

- **Line length 90.** `golines` wraps the whole tree and never joins lines;
  the `wrapform` linter (`tools/wrapform`) keeps wraps consistent: a list
  splits all its items or none, neighbour calls of one function share one
  shape, a call is one line or one argument per line. `make fmt` fixes both.
  `wrapform` is built into the golangci-lint of `nix develop`
  (`nix/golangci-lint.nix`); any other golangci-lint fails on the config.
  Comments and `//nolint` go on their own line above a statement golines may
  split: a trailing one counts toward the width, and on a split a `//nolint`
  moves to the last line and stops covering the line it was for.
  `golangci-lint fmt` regroups some imports that lint accepts.

- **CLI layers.** `cmdline` (the parser) ← `cmdline/command` and
  `cmdline/table` (generic: no Headscale import but `cmdline/...`, held by
  `TestImportsNoProgram`) ← `cmd/headscale/cli/command` (Headscale's binding:
  the session, problem sentences, lookups, the `Program`) ←
  `cmd/headscale/cli` (the commands). Commands call the generated v0 client
  directly; what anyone needs on top of it is generated into
  `gen/client/headscale/v0` from the templates in `cmd/gen-openapi/` (paging,
  `Result`/`Err`, decoding held to `client/shape`), and `client.New` builds
  it with the transport (version check, timeout, unix socket).

- **zerolog**: prefer single-line chains; fields several calls share go on
  a sub-logger (`log.With()...Logger()`). When building an event
  incrementally, reassign it (`e = e.Str("k", v)`); otherwise the field is
  silently dropped.

## Generated files — do not edit

- `gen/`: `make client` from the OpenAPI spec.
- `hscontrol/types/config_docs_generated.go`, `nix/options.generated.nix`,
  `docs/ref/configuration-options.md`, `docs/ref/config-example.yaml`:
  `go generate ./hscontrol/types/`.
- `services.headscale.settings` options come only from
  `nix/options.generated.nix`. Never declare one in `nix/module.nix`; the
  module only sets values, below `lib.mkDefault`.

## Dependencies

- Any `go.mod`/`go.sum` change needs `go run ./cmd/vendorhash update`, or
  `nix build` breaks.
- `go.mod`'s `go` directive must not exceed the pinned Go (the `go` pin); nix builds
  use `GOTOOLCHAIN=local`. `go get` raises it silently.
- Full rules: `tools/bump/AGENTS.md`.

## Testing

- Prefer `hscontrol/servertest/` (in-memory) over `integration/` (Docker).
- Test data lives in the repository; a test never reads a file from outside
  it. Captures go into `hscontrol/servertest/testdata/steps/` as recorded,
  whatever their size: the large-file hook excludes that directory.
- Integration flakes are almost always code. Read `hs-*.stderr.log` before
  blaming Docker.
- Some races surface only on SQLite or only on PostgreSQL (`hi run --postgres`).
- `.github/workflows/soak.yml` runs every property and fuzz target nightly
  with a long budget, found by name alone: call a property `TestRapid*`,
  and nothing but a property.
- Property tests (`hscontrol/policy/policymodel`, `*_property_test.go`) hold
  filters, peers, routes, change routing and delivery to a reference. Read
  `hscontrol/policy/policymodel/README.md` before changing them or when one
  fails. A failing seed is never fixed by widening a tolerance.
- `policy.capability_sources` and `policy.filter_chunks` are on in test
  binaries unless `HEADSCALE_TEST_CAPABILITY_SOURCES` or
  `HEADSCALE_TEST_FILTER_CHUNKS` is `false`. A test that needs a mode pins it:
  on through its configuration or the switch, off only through the switch
  (`t.Setenv`, so not in a parallel test). Docker runs take
  `HEADSCALE_INTEGRATION_CAPABILITY_SOURCES` and
  `HEADSCALE_INTEGRATION_FILTER_CHUNKS`.
- `HEADSCALE_DEBUG_POLICY_AUDIT=1` (on in integration tests) holds everything
  served to a policy compiled from scratch; a mismatch fails the test. With it,
  the mapper package needs a `-timeout` well past 10 minutes.

## Public contract

The NixOS test kit is consumed by other projects: the "Contract" in
`nix/README.md` (`nix/testkit.nix`, `nix/testkit-peer.nix`, the embedded DERP
region, `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR`, the CLI commands
`hs-authkey` calls). Breaking it needs a "NixOS test kit" BREAKING entry in
`CHANGELOG.md`.

## Changelog

Read `.agents/skills/changelog/SKILL.md` before any edit to `CHANGELOG.md`.

## Releases

Read `.agents/skills/release/SKILL.md` before any release step: a release
branch, a tag, the text of a GitHub release.

## Commits

Go style: `package: imperative description`, e.g.
`state: fix policy change race in UpdateNodeFromMapRequest`. Not Conventional
Commits.

Integrate branches by rebase only (`gh pr merge --rebase`); no merge commits.
