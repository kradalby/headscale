# Rebasing graph on main

`kradalby/graph` is a long-lived fork of `main`. It moves by rebase only.
Goal: every fix, security hardening, performance gain and test from either
side survives. Nothing is dropped without kradalby's approval.

## Upstream first

A bug found on graph that also exists on main is fixed on main first
(PR to `juanfont/headscale`), then arrives by rebase. Never fix it only on
graph. A graph-only bug is fixed on graph with a test that fails before the
fix.

Every bug, and every main commit that fixes one, also follows `PBT.md`:
a generic property goes red on the pre-fix tree without hints before the
fix lands.

Graph fixes to code main shares (found by running graph-only tests against
main) go upstream too, before the merge.

## Before

1. `git fetch upstream`. Rebase onto current `upstream/main`. Record four
   refs: merge base, new main tip, old graph tip, new graph tip.
2. Tag the old tip: `git tag graph/pre-<main short sha> kradalby/graph`.
   Keep it until review closes.
3. List `old-base..new-main`. Class each commit: fix, security, perf,
   feature, test, ci, docs. Test-only commits count: they guard fixes.
4. Work with `TMPDIR=~/.cache/tmp/<label>`; `/tmp` is a small tmpfs and fills.

## During

- Port each main commit to the graph owner of its code. Main's `NodeStore`
  and mapper workers live in `state/world.go` and derived cells; filters,
  peers, routes and via in derived cells; capability decisions in
  `policy/v2/fallback.go`.
- Never resolve a conflict by taking one side whole, tests included. Port
  main's assertions into graph's test body.
- A main test that cannot run on graph is translated, never deleted. Name
  the translation in the commit message.
- Check fixture settings main added (WAL, cleanup waits) in every fixture,
  not only the files its commit touched.
- Prose merges: no doubled paragraphs in `AGENTS.md`; doc comments match the
  code; old `CHANGELOG.md` entries kept; `DECISIONS.md` anchors resolve.
- `CHANGELOG.md`: graph's `## Unreleased` section stays on top and tracks
  every graph change. Below it, main's text stays byte-identical to main:
  `git diff <main> -- CHANGELOG.md` shows graph's section alone.
  `tools/changelog-check.sh` spares graph's section the link and
  "Unreleased" rules and checks main's newest section in full.
- Keep a ledger outside the tree, one row per commit:
  `commit | class | retained / equivalent (where) / dropped (why, approved) | test`.
- Record each approved behaviour change or drop in `DECISIONS.md`, titled by
  what the branch does.

## Verify

All must hold on the exact final SHA before it replaces `kradalby/graph`.
A pass on an earlier commit is not evidence.

- **Suite**: `go test -race -count=1 ./...` uncached, in all four
  `capability_sources` × `filter_chunks` modes (`make test-options`).
  `-timeout` 90m for state and mapper. CI covers the mixed modes only
  nightly (`policy-modes.yml`).
- **Tree diff**: per path, compare `base..old-graph` with `main..new-graph`;
  every missing hunk is shown to exist in main. Read leftover hunks.
- **Test parity**: name lists (Test, Benchmark, Fuzz, Example) for main, old
  graph and new graph; every missing name maps to an equivalent. Then diff
  assertions per test against main; run main's version on graph with
  `go test -overlay`. No new `t.Skip`, widened wait or loosened assertion
  without a written reason.
- **Soak**: every func calling `rapid.Check` is named `TestRapid*` and
  nothing else is; replay `soak.yml`'s jq/awk guard locally;
  `MIN_PROPERTIES` equals the real count.
- **Flakes**: timing tests run `-count=12` under load on both trees.
- **Delivery**: a write that changes nothing visible (offline node request,
  no-op expiry, unchanged policy reload) wakes no viewer and clears no state.
- **Concurrency**: new lock acquisitions follow the documented order. No I/O
  inside `Graph.mu` or an `UpdateChecked` check. Incremental indexes never
  read the clock; a rapid test compares incremental with from-scratch.
- **Wire**: status codes, bodies and config output match main, or carry a
  `DECISIONS.md` entry and a `CHANGELOG.md` line.
- **Performance**: `-benchtime=1x` smoke of every benchmark on both sides.
  Paired `benchstat`, `-count=6`, for the `AGENTS.md` set and
  `BenchmarkMembershipWrites` (`hscontrol/mapper`); compare only identical
  bodies; allocs first, time second. Explain any regression over 5%. The
  lock-order checker is off in benchmarks; times taken before it was include
  it, which can hide or fake a change, so measure both sides again.
- **Deps**: `go mod tidy -diff` prints nothing. After a `flakehashes.json`
  conflict, blank its `goModSum` before `vendorhash update`: a carried-over
  fingerprint skips the recompute and leaves a stale `sri`. `nix build` passes.
- **Integration**: per `cmd/hi/README.md`, SQLite and PostgreSQL.
- **Pending upstream**: commits after the rebase point are listed, with
  their tests pre-adapted on a scratch tree.

## Review

Four independent reviews. Reviewers are not the rebaser and take its notes
as a map, never as proof. Each finding is checked by two refuters.

- **A. Main retained**: each main commit is present or equivalent.
- **B. Graph retained**: each old graph fix, gain and test is present.
- **C. Bug hunt**: correctness and security of graph against main.
- **D. Executed**: tests, parity and benchmarks run, not read.

Each finding: fix on graph, or upstream first if main has it too.

## Mechanics

- Turn rerere off (`git -c rerere.enabled=false`): its cached resolutions
  are from older rebases.
- When main reformats the tree, rebuild each graph commit by tree: main's
  blob where graph left a file alone, else graph's blob through main's
  formatter. Hold the result to the pre-format tip by token comparison.
  Commits written before the reformat are applied as cherry-picks of
  formatted copies; a conflict whose sides differ only in layout takes the
  incoming side.
- A clean cherry-pick runs no hooks: commit picks with hooks on.
- Regenerate generated files at the tip; intermediate commits may not
  compile.
- Keep `TMPDIR` short: unix socket tests fail on long paths. Warm the lint
  cache before committing under a low `GOMAXPROCS`, or the hook times out.
- No `Co-Authored-By` lines naming Claude; a rewrite drops them.

## After

- Push only on kradalby's approval.
- Fold new lessons into this file.
