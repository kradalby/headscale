# Property-based testing on graph

Goal: one generic simulation of headscale that runs for a long time and
tries to break the system. It is built from reusable generators and
oracles: real-world inputs, real-world expectations. Each bug, from any
source, widens it, so a long soak finds bugs nobody anticipated.

## Rules

- **P1 Generic.** A generator draws from the whole domain: users, nodes,
  policies, edits, time, sessions, restarts, failures, interleavings. Reach
  comes from exploring the state space, never from a branch that steers
  toward one bug.
- **P2 No cheats.** Forbidden: `if` paths, nudges, weights or scripts named
  after a bug; fixed phase scripts; widened tolerances; exemptions that skip
  a case the contract covers. A property shaped around one bug is a unit
  test.
- **P3 Contract oracles.** Expectations come from documented behaviour:
  `DECISIONS.md`, `docs/`, and SaaS captures (`hscontrol/types/testcapture`,
  `hscontrol/policy/v2/testdata/*_results`, `hscontrol/testdata/tailscale_api`).
  Never from the code under test. No documented rule means a decision is
  missing: record it first.
- **P4 Shared, by default.** Generators live in `policymodel`. Oracles are
  registered by the test constructors in `statemodel`, `state`, `mapper`
  and `servertest`: audit, valid domain, served vs from-scratch, ledger.
  A new property inherits all of them without opting in.
- **P5 Captures are tests.** A SaaS behaviour becomes a capture, then a
  rule in the reference model the generators are judged against.

## Every bug

Applies to bugs found by review, users, CI, soak, a capture or a rebase.

1. Reproduce it with a unit test, or a SaaS capture where SaaS defines the
   behaviour. It fails before the fix.
2. Ask which generic property should have caught it, and why it did not:
   reach (never generated), observation (not judged), or oracle (judged
   wrongly).
3. Widen generators or oracles under P1–P3 until an existing end-to-end
   property fails on the pre-fix commit **without hints**. Record the
   command, seed and number of checks.
4. Fix the cause. Both the unit test and the property pass.
5. Commit in this order: the widened generator or oracle, then the failing
   test, then the fix. Keep the unit test as a pinned seed.
6. Main has the bug too: upstream first (`REBASE.md`).

A bug the property cannot reach yet is listed under **Gaps**, with the
missing generator or oracle.

## Planted bugs

The reverse check. It runs on each quiet soak, and before a new property or
oracle lands.

1. Plant one plausible fault in a scratch worktree: a dropped write, a
   swapped order, a clock read, a skipped wake, an off-by-one, a missing
   lock, a wrong status code.
2. Predict which test should fail, and why.
3. Run the unit tests and the properties at normal budget.
4. If the fault survives: classify it as reach, observation or oracle.
   Widen under P1–P3 until the predicted property fails, then discard the
   fault. If the fault does not change the contract, it is no bug: note why.
5. Record the fault, the result and the fix of the gap under **Gaps**.

`/pbt-explorer` drives long soaks and planted bugs.

## Rebase

Each `main` commit that fixes a bug with a test:

1. Before porting, run its test on graph. It goes red, or graph shows it
   never had the bug.
2. Run the properties on the same pre-port tree. They go red too, or the
   bug goes through **Every bug** steps 2–3 before the port lands.
3. Port. Both go green.

## Hygiene

- Properties are named `TestRapid*`, and nothing else is. Heavy slots are
  named in `tools/pbt-soak.sh` in the same change.
- A deleted test first moves its checks into a shared oracle.
- A new draw moves every fixed seed. Run the shrink tests without `-race`:
  they skip under it.
- Concurrency is driven by a deterministic scheduler, not by sleeps. A
  wall-clock oracle is no oracle.
- State the PR and soak cost of each change.

## Replay a soak failure

- Replay the failing check's seed, the `(or -rapid.seed=N)` of rapid's
  report, with `-rapid.checks=1`. The run's base seed (`ran:`) replays its
  first check, not the failing one.
- "flaky test, can not reproduce a failure" is rapid's verdict on its
  shrink, not on the bug: the yield scheduler's draws follow which
  goroutines reach a point, so the failfile's bitstream overruns. The
  check's seed still builds the case, and may fail on every run.
- Seeds given by hand are large and random. Check number i of a run, from 0,
  runs on seed + i(i+1)/2, so runs on small neighbouring seeds share checks:
  21 and 44 both reach 99, and one failure looks like two.
- rapid replays every `testdata/rapid/<Test>/*.fail` before it generates.
  Delete that directory between native replays, or every seed reruns the
  last failure.
- Seeds that pass natively go to Rewind (`nix/rewind/README.md`). The
  `server` suite skips `TestRapid*`, so name the package:

  ```sh
  rewind test --schedules 100 -run '^TestRapidX$' ./hscontrol/servertest \
      -rapid.checks=1 -rapid.seed=N
  ```

  A failing schedule leaves `failure.rwd`, which `rewind debug` replays
  identically; `rewind cat RUN STEP FILE` reads the guest's database as it
  was at any step.

- Leave `GOMAXPROCS` unset under Rewind. Set above the guest's cores, a
  case of seconds ran for many minutes: Go's spinning threads keep the CPU
  without moving the VM's clock.
- A recording holds the binary it ran, so the fix cannot replay it. Red to
  green is the failing schedule recorded before the fix and the same seed
  passing every schedule after.

## Gaps

One line per gap: `bug or fault | missing reach, observation or oracle | plan`.

- missing lock (GC without ownersMu survives every property) | the witness sees order, not absence; no level interleaves the GC with a user delete or tag write | GC and tag writes in the DB level
- network I/O under the graph lock or a leaf lock | the witness hooks database statements only | hook the HTTP clients
- witness unjudged in db, graph, api, cli test binaries | `RunAudited` lives in state, which db and graph cannot import | a judge in lockorder
- inactivity timeout counts from session end; docs say offline, grace later; base too | collector oracle bounds from session end | decision
- collector armed at half the timeout on session end survives a deep run | reach: an ephemeral node left sessionless before a pass is rare | weight lifecycle draws
- collector that never deletes survives | closed: `mustCollect` fails a sessionless ephemeral node stored past its last arm (session end, stream, register exchange, restart) plus grace and timeout | done
- plant: collector deletes a node made permanent (IsEphemeral rechecks dropped) | closed: a login may leave before its first poll; short-clock cases weigh ephemeral joins and ownership steps; caught in 5 of 5 seeds by 457 checks | done
- plant c10: a re-arm keeps the earlier deadline | reach: a timer armed under a live session (the flap's old session ending) then re-armed by the end for good was rare; the end step now flaps first, short-clock cases weigh it up; caught in 5 of 5 seeds by 105 checks | done
- found: a front-door race restored nodes the collector took during its quiet (its orders were drawn before) | observation: stored judge after the race | fixed (keepCollected)
- found: a login on a tagged node whose device holds the login user's own node took the tagged node in the model; the server gives the user its own node (docs: a node per user per device) | oracle (harness) | fixed (`claims`)
- found: a burst moved a primary off a router and the router back unseen (expired, then renewed), so the model failed back | observation: the burst read the election history at its end only | fixed (elect after each burst edit)
- found: an admin's expiry of an expired router still polling elected it at the write's instant, its deletion then gave the route to the lowest healthy router; the race left it judged, as a waiting device counted as a router that could take it | oracle (harness): `served` took a waiting device for a router | fixed (`served` skips waiting devices)
- restart re-arms every ephemeral node's timer from server start; docs say "offline for" the timeout, base too | must-go bound counts from the restart | decision
- plant: restart arms online ephemeral nodes only | closed: caught in 5 of 5 seeds by 242 checks once short-clock cases weigh ephemeral joins | done
- OIDC cases outside the bubble; their weather judges no grace (wall clock) | closed: the mock IdP listens on memnet, and the server reaches it by the context of its requests, so every case runs on the bubble's clock and its schedule | done
- restart showed an offline peer's last contact, not its disconnect time (OfflineSince unpersisted) | closed: every offline row write, re-register included, stores what peers render (`nodeRow`); front-door restart + ledger, long cases | done
- relogin with a key tagged with a deleted tag, long front-door cases, base too | model keeps the key usable | open
- outage batch linger off in the bubble | it waits on the clock under a node lock (Go #77687) | non-synctest idle
- expire-now and a login in one clock tick keep the expiring key | the instant is unexpired (strictly after) | decision
- `generate config --running` not driven | the property reads v0 `/config`, which the CLI prints as sent | CLI against the socket in the config property
- config: one key's value is often missed at the PR budget (the `extra_records_path` bite needs soak depth) | reach: keys drawn uniformly over all leaves | sections or swarm weights per case
- config: no runtime move but the records watcher; nameserver URLs with credentials and provider literals not drawn | reach | DERP, policy and user writes beside the reads; credentials in every URL-like leaf
- planted: served copy dropping an explicit empty list (plainFields' clearable case) survives 1000 checks | no bug: the loader never makes a nil list, from file or environment; TestRoundTrip holds Go-built configs | none
- audit not drawn per case | `HEADSCALE_DEBUG_POLICY_AUDIT` is process-wide, and off it judges nothing | decision: keep it on wherever the soak runs
- options drawn per case at the world (matches scratch) and the front door only | route, hub and delivery pin modes as subtests with per-mode floors; primaries, durable and HA pin theirs | per-mode floors through `Floor`, then `DrawOptions`
- one user-name pool with no `apiCreates` filter | levels do not judge refusals | WP8
- planted: tie on `SessionStart` broken by the highest ID survives every property (unit tests catch it) | the route property ties starts in its bubble but judges no election; delivery judges elections on the wall clock, where starts never tie | delivery in a `ClockCase` with the clock alphabet
- planted: via order forgetting its incumbent survives | no bug: the via election ignores the incumbent (session ordering is a fixed preference) | none
- mapper floors (`requireAlone`, delivery's) are budget-gated counts, not rates | no rate to hold a binomial floor to | rates from deep runs, then `Floor`
- planted: `SameRender` ignoring the applied expiry survives the route property at 1000 checks and the front door (`TestSameRender*` catches it) | reach: a sweep applying an offline node's due key while a session holds the node is rare | lean deadlines toward nodes sessions read
- clock in hub and delivery properties | they draw `Scenarios` on the wall clock | `ClockCase` + `ClockScenarios`, as the route property
- front-door weather and the ephemeral clock step skip nodes with a deadline | a key expiring mid-step asks the client to log in again, which the steps do not model | model the re-auth answer, then drop the filter
- front door: a key expiry's value unjudged, presence only | a client renewing its expired key moves it | model the renewal
- DB level: one backend | SQLite only; PostgreSQL (postgrestest) is real TCP, no crash copy | draw it outside the bubble
- DB level: no sessions or clock | a crash with a key due or a session live never happens | sessions and deadlines in its alphabet
- DB level: refusals unjudged | a refused write must change nothing, not be the right refusal | refusal oracle, WP8
- planted: no `userUpdateMu` in `writeUser` survives 1000 checks | reach: a user write's refresh must fail after its commit while a contending delete commits in between; per-op faults and `policymodel.Contending` reach each part, rarely all | open
- contention drawn by the DB level only | `policymodel.Contending` is in no other level's alphabet | draw it where a level judges what each write answered
- Go 1.27.4 throws in `Schedule.idle`'s `runtime.Stack(all)` (`tracebackHexdump`), seen in DB-level runs | the crash kills the process, so no seed | reproduce; report to Go
- torn v1/v2 list (C2#11), main too | readers judge ids and expiry, not routes; no racer fails a route over | port juanfont/headscale#3829 by rebase, then routes in the read projection
- policy stored before install, read through GET | no policy write races a reader | policy writes among the racers
- reads outside races | weather and stream steps read nothing | reads in every scheduled step
- request perturbation (If-Match, invalid bodies, scopes), per-version precedence | not drawn | precedence table from `DECISIONS.md`
- `apiCreates` narrowing in `Steps` (4268e4390) | the front door's identity step sends refused names; `Steps` levels never do | refused edits apply as no-ops, levels judge the refusal
- stale replay is logout only | map request, register, SetDNS from an old persist not drawn | more stale racers
- v2 500 on a delete mid-write (main only) | the front door does not run on main | overlay
- planted: `LogoutNode` without its node-key check survives 1000 front-door checks (unit tests catch it) | reach: a stale logout × key login pair whose lookup lands before the login is rare | weight races by pairs, not shapes; deeper steps in the soak
- planted: v1 expire answering 2xx for a node gone survives | a race cannot tell it from the order where the expiry ran first | an expiry after a delete outside races
- P01 Disconnect clears Unhealthy when 2->1 sessions | reach: HA property never has the prober mark a new session unhealthy (two cycles on one epoch) while the old session waits out its reconnect grace | HA prober under the yield scheduler with patient session ends
- front-door election history (`fd.elect`) misses commits inside `quiet()`: timer-driven grace ends and session ends, collector passes | observation: elect reads after each edit and step and before each sweep, so a primary a commit inside the quiet moves and moves back is never seen | an election hook on every commit (the world's commit callback feeding `fd.elect`)
- planted: a check rule without checkPeriod resolving to 0, not 12h, survived the front door | observation: nothing read `SSHCheckParams` | closed: `TestRapidSSHFollowsReference` holds it to `Ref.SSH`
- SSH check period judged at the policy level only | observation | closed: `statemodel.Stored` holds `State.SSHCheckParams` to `Ref.SSH`; the front door's ssh step holds the callback to it (approved inside the period, held after; the bubble waits out periods up to a minute, which a check rule the ssh step writes mostly draws)
- `Held.ssh` took groups, members, `*` and localpart as possible only (planted localpart-any-domain survived the deep levels) | oracle | closed: `Held.ssh` judges through `Ref.SSH`
- SSH approvals across steps unjudged | oracle | closed: the front door models approvals (`frontdoor_ssh_test.go`): kept over an unchanged policy and inside the period; dropped on a changed policy, a write that expires the source, an owner change, deletion and restart; a recheck draws a wait, a restart, the source's owner moving to another user still checked, or its expiry and renewal before it, and a later step polls an earlier approval again
- SSH approval lifetimes the docs leave open (main and graph agree on each) | decision | for the user: any changed policy clears every approval, not only a change to the rule granting it; a write that leaves the source expired clears its approvals, but a key that lapses by its deadline only holds them while expired, and a renewal brings them back; an admin's expiry at the instant of the write counts only once the clock moves past it (`IsExpiredAt` is strict), so it clears nothing; an approval made while its source was expired stands once the source is renewed; an owner change and back revives an approval; a rejected later check leaves the approval standing
- found (F39): a recheck expiring and renewing an ephemeral source the collector may have taken left both writes out, yet the model dropped the approval and wanted hold; the server, never written, accepted | oracle (harness) | fixed: the expiry shape is drawn only for a source the collector cannot take; a poll of a collectible source the server no longer stores may answer refuse (no source, no check rule), every other answer judged as before
- numeric e-mail local parts not drawn; production skips them for localpart, the reference says nothing | reach, decision: a numeric login is a UID | decision, then a numeric e-mail in `userEmails`
- malformed checkPeriod (`abc`) refusal not drawn | reach: its error is `time`'s, no sentinel | sentinel, then a defect
- plant: render ignoring an OS-only hostinfo change | closed: session host writes move hostname, OS, OS version, services and SSH keys alone or together (`policymodel.HostMoves`); Sessions catches it in 3 of 5 seeds within 1000 checks | an OS-only move is one host write in about fifteen
- plant: routes compared by count | closed: an announce may replace announced routes in one report (`Announce.Withdrawn`); Sessions catches it in 5 of 5 seeds within 1000 checks | done
- plant: profile equality ignoring DisplayName | closed: users are created with display names and change them (`SetDisplayName`); `Stored` and the DB level read them; Sessions catches it in 5 of 5 seeds within 100 checks | done
- `TestRapidServedFiltersFollowReference` judged address form only, so never reached `ruleForm` | closed: it draws the source mode per case and judges capability form through the rendered netmap; plant 01 (GRE as a capability protocol) fails it in 5 of 5 seeds | done
- plant: a hostname report overwriting an admin-set name | closed: the Sessions and Delivery level holds an admin's rename through later writes (`statemodel.AdminNameDiff`, CHANGELOG "A node name follows a new hostname at login, unless an administrator set the name"); Sessions catches it in 5 of 5 seeds within 1000 checks | the front door's v2 rename not held yet
- admin name equal to the hostname-derived label, and a hostname report outside a login | decision: production (main too) follows the hostname whenever the name looks derived, and on map requests as well as logins; the CHANGELOG names logins only | for the user
- planted: CLI default page size above v0's largest, or 0, survived every CLI property | reach: each set a page size | fixed: `drawPageSize` draws the CLI's own a tenth of the time; the collection, workflow and transfer properties still pin 1 to cross pages
- device approval (main) not drawn | closed: the generator draws waiting devices and approve/deny edits; `Ref` drops them; a held `device` judge holds a waiting client to no peers, filter, SSH, DNS or primary routes; the front door draws `node.device_approval` per case, turns it at restarts, joins by the documented admission (by-hand registration approves, keys and OIDC wait), writes decisions through v0 and v2, and logs other users in on a known machine; batch-12 plants 02, 04, 08, 09, 10 caught in 5 of 5 seeds | plant 03 (`RoutesForPeer` gate) unobservable: a waiting device is never a peer nor has one, so the mapper never asks
- what a waiting device is to the policy (main and graph differ, docs silent) | decision: main compiles it into every selector (approved nodes' filters and SSH principals name its addresses, its own nodeAttrs apply); graph leaves it out of the compile until approved. Judges are neutral (`TODO(kradalby): approval/pending-in-rules`, `approval/pending-self-attrs`) | for the user
- found: a waiting device's announced routes met no auto-approver, nor did its approval, so they waited for its next report; main approves them | closed: decided as Tailscale (KB 1337: auto-approvers apply at advertisement; KB 1099: approval works at once, and the client sends nothing on it); `autoApprove` approves for a waiting device, `Stored` holds the record, `Ref` still serves nothing of it; plant (graph's old `NodeCanApproveRoute`) caught in 5 of 5 seeds by 66 checks (Sessions) and 26 (front door) | done
- found: db `TestAutoApproveRoutes` failed after 021c9fa97: its user node, waiting by zero value with no user loaded, met tag approvers only | no gap: a fixture production never builds (device approval off approves at registration and migration; the world loads each node's user); plant (the waiting path drops the node's user) caught in 5 of 5 seeds within 104 checks (Sessions) | fixture approved; `TestNodeCanApproveRoute` judges each approver kind for a waiting node outside the compile
- pre-approved keys not drawn | v1 key create has no `preapproved`; v0 has | front door keys through v0
- plant: API rate limit keyed per connection (ip:port) | closed: `TestRapidAPIRateLimitPerClient` draws trusted proxies, peers, ports and proxy headers and holds 429s to one limit per client (IPv6 /64); caught in 5 of 5 seeds within 5 checks | done
- plant: X-Real-IP read when X-Forwarded-For names no client | closed: the same property sends X-Real-IP and True-Client-IP, which the docs say are never read; caught in 5 of 5 seeds within 53 checks | done
- plant: a refused policy check keeping its slot hung the file-reload history | closed: Sessions writes a refused policy before a policy write and holds the next check to answer, not busy; caught in 5 of 5 seeds within 1 check | done
- plant: ACLs left out of the resolved destination limit | closed: `TestRapidPolicyWritesHoldResolvedDstLimit` lowers the limit below the compile's entries and holds the write refused; caught in 5 of 5 seeds within 4 checks | done
- plant: the resolved destination limit counting rules whose sources resolve to no node, or via grants as plain rules | closed: `TestRapidPolicyWritesHoldResolvedDstLimit` is two-sided, a write at exactly the compile's entries accepted; the old counting, either half alone, caught in 5 of 5 seeds within 12 checks | done
- plant: the losing one of two concurrent deletes answering ok | no gap: the front door's deletion × deletion race catches it in 5 of 5 seeds within 686 checks | none
- plant: the resolved destination limit leaving out a via grant's autogroup:internet entries survived 4000 checks | closed: oracle, it counted via from the estimate under test; it now counts what each router is served, and an over draw takes one under the entries half the time; caught in 5 of 5 seeds within 103 checks | done
- plant: a rewrite meaning the policy in force reported as a change survived 4000 checks of the file-reload history | no gap: `TestRapidSessionsFollowGeneratedScenarios` writes renderings that mean what is in force and holds them to no announcement and every SSH check approval kept (DECISIONS.md); caught in 5 of 5 seeds within 17 checks | none
- plant: a login on a device of several tagged nodes renewing another of them (dfdb80fae's fix reverted) survived 4000 checks | closed: another profile of a device may have the admin tag the device's nodes, then one of their clients logs in again, interactively or with its key (about 20 and 40 per 1000 checks, floors on both); caught in 5 of 5 seeds within 169 checks | done
- a logged-out client's login on a device of several tagged nodes not drawn | it presents no key naming a node, so it adds a device (and a tagged key may convert the device's user node), which the model does not carry | model a login adding a device on a known client
- plant: incremental sides skipping the holders of a dirty node's old addresses, or of a refreshed node's addresses, survived 4000 checks | no bug: both find only nodes sharing an address, which State never admits (`checkNodeAddresses` at start, `nodeDomain` in tests); in the domain a node that takes a freed address changed its own and is dirty already. A probe failing on any extra holder never fired in the four sides properties of `policy/v2` and four world properties of `state`, 1000 checks in each mode; it fires on the out-of-domain `TestStreamRemovalOfSharedAddressSendsPeerList` | none
- plant: sides `retarget` skipping the routers of routes whose cover moved survived 4000 checks | no bug: `targetsOf` reads a node's own facts and the side plan, never the cover counts, and a new plan rebuilds the sides, so `retarget` recomputed what `refreshFacts` did; the same probe found no target it changed | removed, and the full build's second `targetsOf` pass with it
- plant: `sameSideFacts` ignoring `IsTagged` survived 4000 checks | no bug: a node is tagged exactly when it has no user (`nodeDomain`), so the user comparison decides it | none
- plant: `policyutil` reduce sending `*` only to nodes with an address survived | no bug: State admits no node without one | none
- plant: `policyutil` reduce matching a route by its start, not overlap, survived the `policy/v2` properties | no gap: on graph reduce is the filter audit's oracle (`AuditFilters` reads `PolicyManager.FilterForNode`), and `TestRapidWorldMatchesScratchWorld` under the audit catches it in 5 of 5 seeds within 12 checks, all four modes | list the audited `state` property for `policyutil` plants
- plant: `GroupBy`'s set past `smallGroupList` built from `is[1:]` survived 4000 checks | no bug: the set decides only which of the old groups a key leaves; a dropped `is[0]` is left, then entered again by the loop over `is`, so every list ends equal and `Done`, by equality, records no change. The grouping plan's `Wide` reaches the path: a probe counted `is[0]` among the old groups 159 times in 20000 checks, every check passing | none
- plant: `Changes`' log fast path taken from a `Cursor` survived | no bug: `Changes` promises nothing from a `Cursor`; the only one (`Snapshot.NodesVersion`) is read by `ChangedSince` alone (`NodesTouchedSince`) | none
- plant: a key's first use overwritten by each later use survived 1000 checks in four modes | closed: observation, nothing read `firstUsed`; the front door reads the key after every join with it (by key, by another profile, by a key login under a new node key) and after a flap with a key already joined, and holds `firstUsed` set from the first join (v0: when a node first joined with the key; a flap's unchanged-key wake joins nothing, docs/ref/registration.md), inside a bubble between the key's making and the join's answer at v0's microsecond, then fixed; caught in 5 of 5 seeds within 26 checks, all four modes | done
- plant: the v1 key delete revoking non-ephemeral keys in use, and removing ephemeral ones, survived | closed: observation, the key-deleted step judged only the refused login; it reads the node's v0 `authKeyId` first (the key it joined with, held to the key while its last registration was with it), then holds the key through v0: a referenced ephemeral key revoked and kept, any other 404 `not_found` (CHANGELOG); caught in 5 of 5 seeds within 17 checks, all four modes | done
- plant: the registration's claim ignoring key expiry survived | no reach: no generator makes a key that expires or expires one (v1 `preauthkey/expire` not drawn); and validation refuses an expired key before the claim, so the claim's check acts only on an admin's key expiry landing between the two, whose outcome is the serial order login, then expiry; only a concurrent reader seeing the expiry before the login's commit can tell (main has the same check; `TestRegistrationRefusesAKeyEndedAfterItsCheck` and `TestClaimPreAuthKey*` catch it) | decision: does a key expiry order before an in-flight registration; then key expiry among the racers, with key reads
- expired pre-auth keys never presented | closed: reach, `TestRapidCredentialsEnd` gives every credential an expiry, ends it through each API that can, spends it, deletes its owner, client or node, and moves the clock to each of those times; it holds who is let in, the v0 record, the lists and the removal by the hourly job | done
- DB level: keys are owners only | `TestRapidDurableStateFollowsAcknowledgedHistory` makes non-ephemeral keys no node joins with, and its projection holds each key's user alone (no first use, revocation, ephemeral bit); the front door holds those | registrations with keys in its alphabet, if a crash between a claim and its node must be judged
- plant: the v0 user filter on keys matching a tagged key its user made (SQL and the page's check both) survived 4000 checks | closed: reach, `TestRapidPagedListsWalk` made tagged keys with no user, and the legacy APIs store the maker as a tagged key's user (v0: "tagged keys never match"); it now makes some with their maker; caught in 5 of 5 seeds within 206 checks, all four modes | done
- plant: the claim ignoring revocation survived 4000 checks | no reach, and the outcome is the same: the claim's `revoked IS NULL` guard still refuses, so only the 401's text moves ("authkey already used", not "authkey revoked"), and only for a revoke landing between the key's validation and the claim; no racer revokes a key a racing login presents, and races judge refusals, not their text (main has the same check; `TestClaimPreAuthKeyAfterRevoke`, `TestClaimPreAuthKeyWaitsForAnEnd`, `TestRegistrationRefusesAKeyEndedAfterItsCheck` catch it) | decision: is a refusal's text the contract; then a key revoke among the racers, with each order's refusal text
- plant: `namedUsers` matching a `user:*@` domain with `==`, not ignoring case, survived 4000 checks | closed: reach, the universe's domain token and e-mails were all lower case; the token is now `user:*@Example.com` and one e-mail `erin@EXAMPLE.com` (main folds case, `TestResolveUserDomainUsesCurrentUsers`; Tailscale's docs say nothing); caught by the `policy/v2` reference properties in 5 of 5 seeds within 100 checks, all four modes | done
- plant: `withNodesByTag` indexing a node's first tag only, and `Group.resolve`'s member loop stopping after the first member, survived the four `policy/v2` properties soak ran them against | no gap: both are reached (multi-tag nodes and two-member groups are drawn; every compile resolves each group uncached in `withResolvedGroups`), but those four judge derived filters, peers and routes, which never read the compile's resolution; `TestRapidModelMatchesProduction` (auto-approval, service hosts) and `TestRapidSSHFollowsReference` judge it and catch each in 5 of 5 seeds within 384 checks, all four modes | list them for `policy/v2` resolve plants
- plant: a rate-limited request answered 429 and still served survived 4000 checks | closed: observation, `TestRapidAPIRateLimitPerClient` judged status only; it now holds a limited request to never reach the API (a 429 refuses: retry after `Retry-After`); caught in 5 of 5 seeds within 14 checks, all four modes | done
- plant: the rate limit key without `Unmap` (an IPv4-mapped peer counted apart from its IPv4 form, and every mapped peer in one `::/64`) survived | no bug: the contract holds a mapped address the IPv4 client's (RFC 4291 2.5.5.2; main unmaps too), but nothing reaches the key in mapped form: Go's listener writes an IPv4 peer of a dual-stack socket dotted, and realclientip writes a mapped X-Forwarded-For entry dotted; a mapped `RemoteAddr` is out of domain (`peerTrusted` would also miss an IPv4 range for one) | none
- plant: a waiting device's `servingRoutes` showing its exit routes survived | closed: reach, `TestRapidNodeWireTime` drew no approval or routes; it draws a waiting or approved device, a subnet route it may be chosen for, and exit routes, and holds a waiting device to none (OpenAPI: a waiting device reaches no peer); caught in 5 of 5 seeds within 4 checks, all four modes | done
- plants: the v0 node list ignoring `?approved=`, and its page token not bound to it, survived 4000 checks | closed: reach, `TestRapidPagedListsWalk` drew no waiting device nor the filter; it now sets device approval among its writes and draws `approved` (OpenAPI: only the nodes with this approval; problems.md: a token is for its filters); caught in 5 of 5 seeds within 14 and 120 checks, all four modes | done
- plants: the v2 device list ignoring `?authorized=`, and a device's `authorized` always true, survived 4000 checks | closed: observation, the front door wrote approval through v2 but never read it back; after each v2 approval write it lists v2 devices, all or by a drawn `authorized`, and holds ids and `authorized` to the model (SaaS capture `device-approval-api`); caught in 5 of 5 seeds within 7 and 25 checks, all four modes | done
- plant: a username with two '@' accepted survived 4000 checks | closed: reach, the username properties drew letters and digits only; `TestRapidUsernameFollowsDocs` draws names over every class docs/ref/oidc.md names and others, and holds acceptance to its rules; caught in 5 of 5 seeds within 8 checks, all four modes (batch-28 plants 04 and 05 too) | done
- plants: rate-limit middleware dropping an allowed request (200, no handler), serving it twice, and the socket dropping v0 survived 1000 checks | closed: observation, `TestRapidAPIRateLimitPerClient` judged an allowed request by status only, and the recorder starts at 200; it now holds an allowed request to reach the API once, a limited one never; each caught in 5 of 5 seeds within 1 check | done
- plants: v0 `servingRoutes` null for a waiting device, a waiting device serving its primaries, exit routes served as announced, not approved, survived 1000 checks | closed: oracle (null read as an empty list) and reach (primaries drawn for approved devices only, approved routes equal to announced); `TestRapidNodeWireTime` rejects null (OpenAPI: an array), draws approved routes among the announced and primaries whatever the approval; each caught in 5 of 5 seeds within 12 checks | done
- `TestRapidPagedListsWalk` took a created node's approval from the fixture (approved) | oracle (harness): a model value read from the code under test; the model now draws it and writes it as an admin's decision (a store-only write left the database approved, so a later decision changed nothing: the first try failed on its own harness). Plant (a new node stored approved whatever its decision) no longer applies, the decision being a later write; old reached waiting nodes through the same write, so no fault tells them apart | done
- plant: anchor coverage counting a same-length reorder (first's index swapped with another rule) | closed: oracle (coverage harness), `ruleChanged` read the same index as the same rule; it counts a rule only where the step kept it at its index (`kept`), all three of an anchor's refs; `TestAnchorMovedIgnoresReorder` fails on the old guard, `TestAnchorMovedPastAShortenedList` panics without the length guard (F37) | done
- plants: `NodeCanApproveRoute`'s containment loop reading the compile's map, and an exit route falling through to a /0 route approver, survived | closed: reach, no contained route or /0 route approver among the cases; `TestNodeCanApproveRoute` adds both, each for an approved and a waiting device (fixtures approved, the waiting one left out of the compile) | done
- plant: a single-use key's join leaving `firstUsed` unset, and one written a minute early, survived 100 checks | closed: observation, a null first read passed and the first value was taken as read; it is now required at the first join and bounded inside a bubble; caught in 5 of 5 seeds within 1 and 4 checks | done
- plant: v0 answering 403, not 404, for a deleted key survived 100 checks | closed: oracle, any 4xx counted as removed; now 404 `not_found`; caught in 5 of 5 seeds within 113 checks | done
- plant: the v1 delete removing an ephemeral key that a node it re-registered interactively still refers to (by `authKeyId`) survived 5000 checks | reach: an ephemeral-key join, a tagged-node login requesting tags and a key deletion never land on one node (100 checks: key deleted 3, login requesting tags 3) | weight ownership sub-steps toward nodes an earlier ownership step touched, or soak depth
- whether an interactive re-registration of a still-tagged node keeps its `authKeyId` (production keeps it; only a user claim that untags clears it) | decision: docs say only "the auth key the node joined with"; the oracle follows the `authKeyId` it reads | for the user
- plant: `filterRoute.moves` comparing a `*` grant's approved routes by count survived 4000 checks | no bug: capability form writes a `*` source's routes by address (`reasonLiteral`), so `capMoved` sees any swap; routes join a `*` destination only on the routers serving them, which moved themselves; with a generator swapping approvals in one write (below) it survived `TestRapidPipelineIncrementalMatchesScratch` and `TestRapidFiltersChangedSoundPreciseAndCarried` at 5 seeds × 1000 checks | none
- an admin's write replacing approved routes (v1 `approve_routes` sets the list) never drawn: no step swapped the approved subnet set at equal size in 7622 | reach | `Approve.Unapproved`, drawn as `Announce.Withdrawn` is, if a plant needs it
- plants: `receiver.reachesAny` ignoring `routed`, `hostPrefixes` without `Compact` survived | no bug: State admits no node without an address; `n.IPs()` holds one address per family, each appended once | none
- plant: `evictsHeldAddress` skipping removed peers survived | no bug: tailscaled evicts an address only while the removed node owns it (`deleteIfOwned`, mirrored by `addrIndex`), and a new holder arrives as an upsert in the same response or in `Node`, which rebuilds; only two nodes on one address reach it, which State never admits | none
- plant: `needsPeerListRefresh` dropping the `Online` clear survived | no bug: every node the world holds has `IsOnline` set (load, registration, session writes), so a peer never renders `Online` nil; the client does drop that clear from a patch (`peerChangeDiff`) | none
- plant: `PeersRemoved` unsorted survived | no bug: clients delete by id (`mapSession`) or sort mutations by id (`MutationsFromMapResponse`) | none
- plant: `peerHostinfoEqual` ignoring `RoutableIPs` survived | no bug: `PeerHostinfo` carries no `RoutableIPs` (nor `Location`), so both sides are empty; announced routes reach peers as `PrimaryRoutes`/`AllowedIPs` | none
- plant: `sameRouteFacts` ignoring the viewer's addresses survived | no bug: a viewer's address reaches its routes only as a source match (`CanAccessRoutes`), and every source a moved address can enter or leave is a role of its side set (`key.side`); `*` holds every admitted address | none
- plant: `mergeRoutes` keeping edits with no routes survived | no bug: `routesOf` gives an empty list, `withRoutes` and the change check treat it as none; only the set's key and sharing differ | none
- plant: `peerSetChanged` ignoring removals survived | no bug: the hub's history keeps the view before the removal, a superset; a reconnect then names a peer the client lacks, which it ignores | none
- plant: `Route` waking viewers of `old.RoutedNodes()` only on `AllRouters` survived | no bug: a node routed in `cur` alone moved its route facts in the commit, so it is in `c.Nodes` (`SameRender` compares approvals and announced routes), or it is new and `old` has no readers of it | none
- plant: `nodeChange.moves(*)` false survived | no bug: the alias cache holds `Asterix.Resolve`, the fixed CGNAT and ULA ranges; compiles add the approved routes from the nodes (`approvedSubnetRoutes`), never from the cache | none
- plant: a map request for another machine's node key served (b36-01) survived | closed: reach, every client used its own keys; the front door's noise step sends a map request naming a node key another machine registered over a client's own tunnel and holds it refused (tailcfg: a request carries the client's own node key); caught within 20 checks. Since: the victim's key must resolve before the request, the answer must be a client error (a 500 passed), and the victim's hostname must be what its client reports; plant (the mismatch answered 500) caught within 10 checks | done
- a map request naming another machine's node key answers 404, as for a node gone; set-dns answers 401 (setdns_test.go) | decision: which client error a machine-key mismatch gets; the oracle holds any 4xx | for the user
- plants: set-dns comparing the name by length (b36-03), accepting an expired node (b36-02) survived | reach: no property called set-dns; the noise step publishes `tailscale cert`'s challenge in bubble cases with MagicDNS and certificates: at the name built from the client's CertDomains, one of its length, another node's, or for another machine's node key, and holds it accepted only for its own name, unexpired (`dns.certificates`: certificates for their MagicDNS names); b36-03 caught within 180 checks, b36-02 within 335 (an expired node still polling with a cert name is rare) | done
- set-dns took its name from the server (the client's CertDomains), skipped a node with none, passed a refusal that was a timeout or a 5xx, and a forged request failed on its name before ownership | oracle: the front door models each node's MagicDNS label (its hostname numbered past held names, CHANGELOG #3202, or an admin's) and holds CertDomains to it while the device may have one; a waiting or expired node still sends set-dns at its name and is refused; a forged request names the victim's own name, the victim eligible; refusals are the endpoint's 401 (another machine's key) or 403; an accepted publish of a value the zone lacks writes it once, and the client resending it, as a CA's retry has it, writes nothing (RFC 2181 5); the four-value cap counts values the zone holds, so it frees on expiry and restart (the test server now removes pending records at shutdown, as Serve does). Plants: CertDomain without `Approved` (caught within 84 checks; the old oracle passed 500), set-dns without the machine-key check (117), its refusal a 502 (79), a re-publish appending again (28; 1000 passed without the resend) | done
- front-door hostnames fixed at join | a hostname reported outside a login moves the name by production, an open decision (above, "admin name equal to the hostname-derived label") | draw hostname moves once decided, and model them
- plants: OIDC userinfo of another subject accepted (b36-06), use_expiry_from_token ignored (b36-05) survived | closed: reach, MockIDP served no userinfo and WithOIDC set no option; it serves userinfo, OIDC cases draw require_verified_email and use_expiry_from_token, logins draw the profile in the token or userinfo (another subject's, OIDC Core 5.3.2, unused), each address verified or not, and the token's expiry, which the node takes; each caught within 59 checks | done
- OIDC token expiry judged by presence only | closed: observation, after each callback the node's v0 expiry is the ID token's `exp` with use_expiry_from_token, none without (the case sets no `node.expiry`); plant (a fixed hour) caught within 33 checks | done
- docs/ref/oidc.md "Use expiration from Access Token" | the server has read the ID token's `exp` since #1067 (7157e14af); `oidc.use_expiry_from_token` says "its token"; the heading is stale | docs fix, for the user
- an OIDC step's claims staged for a login `untag` then left out, kept for a later login, and a deleted user's subject kept | oracle (harness): the node is drawn among those the subject can claim; a left-out login clears the claims and token expiry; a deleted user leaves `oidcUsers` | done
- plant: a verified ID-token address marking another userinfo address verified (b36-07) survived 1000 checks (`TestMergeEmailClaims` catches it) | reach: both sources carrying an address is not drawn while their precedence is open (below) | draw it once decided
- which of the ID token and userinfo wins when both carry an address, or a username (main and graph: userinfo) | decision: docs name both sources (docs/ref/oidc.md, "Supported OIDC claims"), not which wins; the oracle draws an address in one source only, and the same username in both (plant: userinfo's address taking the token's flag, caught within 218 checks) | for the user; then draw both addresses and distinct usernames
- plants: MachineAuthorized true for a waiting device (b35-09), a pasted key not trimmed (b35-01) survived | closed: a join holds its last register answer's machineAuthorized to the device's approval (SaaS capture device-approval); key joins send the key with whitespace around it (CHANGELOG); caught within 25 and 0 checks | done
- plant: a logout's 1970 sentinel stored as the expiry (b35-06) survived | closed: observation, the logout step reads the node's v0 expiry and holds it between a day before the logout (SaaS capture expiry, D5-logout-tagged) and the read; caught within 19 checks. Since: held to headscale's stamp, inside the request at v0's microsecond; a key already expired or due keeps its expiry exactly, and the step picks expired nodes too; plants (the stamp an hour early, an expired key's logout stamped) caught within 3 and 5 checks | done
- a logout stamps the node's expiry with the logout's time (hscontrol/auth.go); SaaS backdates a tagged node's by about a day (capture expiry, D5-logout-tagged) | decision: the oracle holds headscale's and does not adopt SaaS's | for the user
- plant: a v0 key create accepting an expiry up to an hour past (b37-01) survived | closed: reach, keys were made through v1 only; a user's key is made through v0 half the time, first sent with an expiry at now or before it, which must be refused expiry_in_past; caught within 15 checks. Since: 422 with problem code expiry_in_past (docs/ref/api/problems.md); plant (a 400) caught at the first check | done
- plant: an OAuth token listing every auth key (b37-15) survived | closed: observation, the case's token now reads auth_keys and lists keys after every key join; it holds no key an API key made (SaaS capture key-list); caught at the first check. Since: another client's token makes keys now and then, and both views are held to exact IDs, the keys tokens made and every valid key with all=true (L-untagged), the envelope decoded strictly; plants (all=true ignored, a token seeing no key) caught at the first check | done
- plants: v0 state used for a reusable key (b37-02; survived 300 checks of the new state judge), `used` ignoring a referring node (b37-04) | no bug from a fresh database: a claim never sets a reusable key's used, and every claim sets firstUsed; only rows of an older schema reach them; `TestAuthKeyOlderSchemaRows` holds both; the front door holds a key's state after each join | none
- b36-08 allowed_domains matched case-sensitively | decided: case-insensitive (upstream #3919, docs/ref/oidc.md); `TestDoOIDCAuthorization` holds it ("email domain matches in any case") | done
- plant: v2 hiding a stored key's revocation (b37-17) survived | closed: observation, the key-deleted step reads a revoked, kept key through v2 as an admin and holds `revoked` set (SaaS capture reauth); caught within 37 checks | done
- plants: v0 dropping the owner of a key with one tag (b37-05), a key's GET ignoring the node that refers to it (b37-06: a removal time while it is kept) survived | closed: observation, the front door reads a key's owner after each join with it (v0: the user, or the tags, user null for a tagged key) and a revoked, kept key's removal (v0: null while a node refers to it); caught within 3 and 37 checks. Since: null must be present, not left out; plants (each left out) caught within 1 and 24 checks | done
- plant: v0 state expired for a revoked, expired key (b37-03) survived | closed: `TestListAuthKeys` revokes an expired key and holds it revoked (CHANGELOG v1 to v0: revoked), used and unused, at the serializer | done
- found: a PAK restart under a node key two nodes share woke the tagged sibling, not the node the key resolves to (052a56d5d) | reach: `TestPAKRestartUnderSharedNodeKeyWakesResolvedNode` reuses one node key; the profile step makes a fresh node key, so the front door never restarts under a shared one | a profile login that keeps its device's node key
- main's fixes since 332a37e82 with code: each reverted on graph survived every `TestRapid*` | closed: reach and observation. 20f8d70df: `TestRapidUserFieldTypes` sends any user field under any spelling with any value. 3ee4efd77: `TestRapidRelayOrderFollowsTheNoiseKey` starts servers of drawn regions, relays, names and Noise keys. 8dcfd9a46: `TestRapidExtraRecordsFileKeepsTheLastGood` and `TestRapidExtraRecordsAreCheckedAtStart` draw records and files the docs take or refuse. 5f82a2f0e, c2def46c5: the front door reads `/admin` and the other open pages at every settle, device approval on and off. 230b73354: another profile joins a device whatever owns its nodes, so a tagged node restarts beside its key user's node; `frontDoor.takes` alone holds whom a login takes over | done
- the file watcher's events (a rename, a deletion, two writes at once) under the last-good rule | the property calls the reload itself; only unit tests drive inotify | a watched file in the hourly-tasks property
- `autogroup:member` and `autogroup:tagged` as tag owners | closed: `Worlds` draws them; `TestRapidTagOwnersFollowReference` holds users, devices and credentials to `View.UserOwnsTag`, `DeviceOwnsTag` and `TagsOwnTag`, which the front door's logins and v2 tag writes ask too | done
- plant b35-03: an expired node's restart answered with its user and login beside `NodeKeyExpired` | no contract: captures keep a register answer's two flags and its auth URL, not User or Login, and the client reads neither on an expired answer; headscale itself sends both when a client logs out and neither on a restart | a SaaS capture of the raw register answer, then judge it
- 1cdc07987 keeps v0 client decoding strict across the oapi-codegen update | no property decodes a lenient answer through the generated client | guarded by the client's unit tests
- `tests` and `sshTests` had no property | closed: `TestRapidPolicyTestsFollowReference` draws both blocks for a world and judges each assertion by the reference (`tests` through the client's own filter, `sshTests` by `Ref.SSH`) on a write, at boot and against stand-ins, and `Explain` by the document; `TestRapidPolicyTextFollowsContract` judges `CheckPolicyText`; SaaS answers in `saas-policy-tests.json` | done
- a deny whose destination is reached in part (one node of a group or tag) | decision: SaaS answers one result a name, a drop, so the deny holds; headscale fails it (`TestRunTests`, dst-alias-partly-reached); not judged | for the user
- an sshTests deny whose source is reached in part (one member of a group) | decision: SaaS lets it hold, as `tests` do in both; headscale's sshTests fail it; not judged | for the user
- a group whose members are each reached by a rule of their own | decided as inventory (DECISIONS.md, "Empty tags use live inventory"): an accept holds; SaaS tests the group as one device and drops it | none
- `tests` under an `autogroup:self` rule | decision: headscale's tests do not read those rules, so an accept fails and a deny holds; sshTests do (SaaS capture sshtest-allpass-autogroup-self-same-user); SaaS answered a drop, but for a user its tailnet does not know, which is no `autogroup:member` either; not judged | a capture with a registered user
- a dual-stack node reached over IPv6 alone | decision: SaaS's made-up devices have no IPv6 address, so it answers a drop; headscale answers reached; not judged | for the user
- a deny between an IPv4 and an IPv6 address | decision: no packet goes, so headscale lets it hold; SaaS calls an accept an error and no capture holds a deny; not judged | for the user
- an sshTests name written as a prefix of one address (`192.0.2.1/32`) | known difference: SaaS refuses it, headscale takes it (the alias forgets how it was written); not drawn | keep the text of an sshTests alias
- `tests` through a snapshot's filter (`RunTestsAgainst` from `State`) | reach: the property expands the filter from scratch; the front door draws no tests | tests in the front door's policies
- names of many (`*`, an autogroup, `user:*@domain`) in a test refused at parse kept a server with such a stored policy from starting | closed: oracle, the property took "refused before its tests" as right for these and returned before its boot check; the boot check now comes first and requires every policy with valid rules to load and serve what it does without tests, but for the forms the parse always refused; plants (each refused at parse again) caught in 5 of 5 seeds within 297 checks; `TestStoredPolicyWithRefusedTestBoots` holds it through State | done
- `State.SetPolicy` with the bytes in force answers unchanged without running tests, `UpdatePolicy`, which every API calls, runs them | documented at `SetPolicy`; the tests hold both | none
- the result space had holes: nobody judged a stored node's keys, hostinfo, names, endpoints, last login user, auth key reference, expiry time, expiry switch, creation, last contact or control address, a user's picture and provider, an entry's own routes and capabilities, its key expiry's value, a map's profiles, DNS settings, DERP map, domain and debug flags, nor the v0 nodes, users and keys as a whole | closed: every field of `types.Node`, its row, `types.User`, `tailcfg.Node`, `MapResponse`, `DNSConfig` and v0 `Node`, `User`, `AuthKey` has a rule in a `statemodel.Fields`, another judge, or says why it is open; `TestEveryFieldIsJudged` and `TestEveryAPIFieldIsJudged` fail on a new one, `TestJudgesSeeEveryField` on a judge that does not look | done
- F41: a callback login emptied a display name the model kept | oracle (harness): the callback's claims carried no `name`, and an OIDC user's display name went through the State; every login updates the whole profile (docs/ref/oidc.md) | closed: a login's claims carry name and picture, from the ID token, userinfo or both, changed or not; a display name edit of a callback user changes the provider's profile, which the next login brings
- a login whose claims leave the name, picture or address out, or whose userinfo request fails for a moment, empties the stored field when userinfo alone carried it, and a policy naming the address stops matching until the next login; main too | decision: not documented, so not drawn | for the user
- the start world's OIDC users belong to a provider no case runs | reach: their claims change through `State.UpdateUser`; the mock provider has one issuer | an issuer per user, or start worlds whose OIDC users are the mock's
- properties taking `-rapid.steps` that no soak slot lengthened: the front door never drew more than 8 steps, `TestRapidHubHistoryHoldsWhatAClientMayHold` and `TestRapidDNSViewRevisionsFollowTheirRecords` their default | closed: listed in `STEPPED`; `TestSoakFindsEveryProperty` fails on one that is not
- a user's claim of an ephemeral tagged node | closed: it stays ephemeral, as on SaaS (probe-EG), and the model says so (`statemodel.ClaimKeepsEphemeral`) | done
- health and metrics after a history | observation: nobody predicts them | the next judges
- the row of an expired node that still polls keeps an older LastSeen until its session ends; a crash in between shows its peers that | reach: no level crashes with a session live | sessions in the DB level
- the front door's client address is one (127.0.0.1) | reach: `LastControlAddress` never changes | addresses per client on the in-memory network
- two operations at once on one machine: a login another one overtook was told the other's user, and a login whose node was deleted under it ended in an error | closed: `TestRapidLoginsAtOnce` and the front door's races (`orders`) hold both, by one rule, `loginmodel` through `loginOutcome`. The first is rare in the front door: two logins share a node only as one user or by its tags, so only a tag tells | done
- a login's routes were auto-approved in a write after the one that takes its node, so an admin's retag in between lost the approval | closed: found by the front door's races, fixed in `state: approve a login's routes in the login's own write`. Another case with the same text was the model's: a login in a browser tells the server no routes, its client's first report does, so Orders now has that report in an order of its own | done
- a decision on a device beside the deletion of the node it names held for the device's other nodes and answered 404 | closed: found by the front door's races, fixed in `state: answer a decision on a device that lost the node it named` | done
- operations drawn at once mostly ran in turn: of 430 pairs a fifth overlapped on one node | closed, one cause each: half of the races were not scheduled at all, a drawn schedule ended after 64 steps, and neither choices nor ranks stop a goroutine inside a request while others run to their end (`Schedule` parks one now); each pair is tallied by what both were on (`collided`) | more than half of the pairs, and a third on one node or key
- a user renamed while a login of theirs with an auth key runs: the node keeps the old name of its owner, in v1 at least, after everything is at rest | bug found by the front door's races, open; the login has read its key's user before the rename commits | the server
- no race had a user deleted or renamed, nor an ephemeral or pre-approved key | closed: reach, Orders draws both, mostly of a user who logs in in the same race | a key an OAuth client made, an expired key
- an SSH check that waits for a person, and a login in a browser that a person rejects, raced with nothing | closed: reach, Orders opens a check before the race and has its approval race the rest (`checkOp`), and draws rejected logins | both open over several steps, a check rejected in a race
- plants: an auth key's description dropped, its maker taken from its owner; an API key's owner not stored, its creation a minute early, one never used not called expired | closed: observation, nobody judged an API key's record; reach, every description was empty and every maker nobody; `TestRapidCredentialsEnd` holds every field v0 gives of both kinds (`v0APIKeyFields`, `apiKeyFields`), the last use too, and v1's list of API keys | an OAuth client's own record, a key an OAuth token made
- an admin's writes of a node that raced with nothing: its approved routes, its name, key expiry turned off, a deadline | closed: reach, Orders draws them | the same writes through v2, and v0's PATCH of several fields at once
- a client that reconnects, and the expiry sweep, ran beside nothing in Orders | closed: reach, both are drawn, the sweep with deadlines that may have passed | a server restart and the collector of ephemeral nodes in a race: both replace what the other operations stand on, so they come with the faults
- a gap the schedule cannot stop in: `State.Snapshot` yields before it reads, so between a read and the lock of the write it decides there is no point (a login's choice of its node, a retag, a rename, a map request) | reach: a plant that drops the login's second look at who may take the node survives | a point after the read
- a policy with `tests` or `sshTests` written into a world that has a history | closed: reach, the front door writes them (`policyTestsStep`) and holds the answer to the reference of `TestRapidPolicyTestsFollowReference`, by one judge (`policymodel.AssertionsDiffer`) | the same text through v1, v2 and the file
- the first use of a key in a race: its time was not held | closed: observation, found by the front door's own check that each judge looks at each field (`sees`); a race notes when its login used the key | done
- `node.expiry` in the front door: a login that gave the default expiry an hour late passed there | closed: reach, each case draws it or none; the plant fails the first case of 2 seeds | `TestRapidLoginsAtOnce` goes once it catches nothing the front door misses
- v1's expire of an API key or auth key that expired before moves its expiry to the present, so at that instant it works | no bug seen: the clock of a server never stands at an instant, a bubble's does | none
- a login under the node key in use beside its node's deletion | reach: `TestRapidLoginsAtOnce` logs in under a new node key only | a restart among its operations
- `State.CreateUser` uses `Save`: a user made under an ID that exists overwrites that user and answers success; main too | no caller sets an ID, so no bug seen; the DB-level property drew one ID twice in a batch until the draws numbered users apart | `Create` on main
- a client that abandons an endpoint report and sends a newer one: the server may commit the abandoned one last, and keep it until the next change | reach: a front-door client's reports wait for each other, as tailscaled's do unless it cancels one; read from the code, not reproduced | a cancelled report among the stream ops, judged by the last one answered
- plants: a node's last seen answered as the time of the request; OSVersion lost at a join; the register method or the maker kept at a login with another key; none was seen | closed, one cause each: oracle, a time's window ended at the present, so a judge that takes its own clock passed (`Fields.Blind` now tries the present too, which also found `SessionStart`); observation, a client's first report repairs what its login wrote before anyone looks (new nodes are judged before it, and a client may never send it); reach, no browser-joined node of the front door ever presents a key (`TestRapidLoginsAtOnce` does, and judges method and maker), and the texts of a client's hostinfo were empty (`fillHostinfo`) | done
- plants: `nodeRow` setting `Approved`; the disco key cleared at a join | no bug: every row write selects its columns and none selects `Approved`; a register request carries no disco key. The same write with the column selected is caught at once | none
- a decision on a device or a client's report beside another write of its node | reach: neither was among the racers | closed: both race
- "polls, and holds no map" in CI, after `quiet` waits for commands | observation: a parked goroutine may wait for a timer or the kernel; the cause is not known, the case does not replay; both hits were OIDC cases, the only ones outside a bubble, at the start, where nothing asks the provider | a stream without a map is work now, so `quiet` waits, and fails with every stack if none comes
- plants: the register method of v1 always CLI; the user, creation time and OAuth client of a v2 device; an auth key's `used`; a row's LastSeen left out; a new node's expiry an hour late; a claimed address in lower case; none was seen | closed: observation, v1 and v2 answers of nodes, users and keys have a rule for each field at every settle (`frontdoor_apis_test.go`); oracle, a judge must say in its table where another value may stand (`Fields.Loose`, `Implied`) and object to one left out; reach, `node.expiry` for the logins of `TestRapidLoginsAtOnce`, an address with capitals | done
- v1 lists the exit routes of a device that waits for approval among its `subnetRoutes`, v0 none | open: v1 is older than device approval and documents neither | for the user, or with v1's removal
