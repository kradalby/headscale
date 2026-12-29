# Graph decisions

Where `kradalby/graph` deliberately differs from `main`, and why. Every
wire-visible difference has an entry here and a `CHANGELOG.md` line
(`REBASE.md`). Remove or rewrite an entry when the difference goes away.

## Confirmed by kradalby

### Remove two unused tunings

`tuning.batcher_workers` and `tuning.node_mapsession_buffered_chan_size` are
gone. A removed YAML key fails startup; a removed environment variable warns
and is ignored.

### Keep legacy v1, keep main's v0 and v2 contracts

v1 keeps gateway-compatible decoding, errors and auth precedence. v0 keeps
main's problem responses; v2 keeps main's wire formats.

### Capability sources on by default

Peers can read selector membership. While a node starts announcing routes, a
client can accept ICMP beyond policy until the address filter arrives.
`policy.capability_sources: false` opts out; see `docs/ref/policy.md`.

### One via router per prefix and viewer, across grants

Separate via grants for one prefix elect over the union of their routers,
as one grant would; the global HA primary wins when eligible. Tailscale does
this (capture `via-grant-v109`); main cancels the route. Failover goes to the
next eligible router, which no capture covers yet. Upstream:
juanfont/headscale#3827.

### SSH check approvals survive an unchanged policy

Set, reload, SIGHUP and API write clear approvals only when the policy
changed, as on main.

### An offline peer shows its disconnect time

A peer that contacts the server without going online (re-register, lite map
request) wakes no viewer and keeps the disconnect time as `LastSeen` in every
map. Main shows the contact time in full maps only. API and CLI match main.
A node offline since its key expired still sends peers its disconnect time.
An offline node's row stores the disconnect time, so it survives a restart;
after one, API and CLI show it where main shows the contact time.

### HA elections follow the expiry sweep

A router whose key expires without a write stays elected until the expiry
sweep commits it offline: up to one sweep interval. Elections change only on
commits; no derivation, and no from-scratch reference, reads the clock.

### What is durable is served

A write committed to the database is served once it answers, whatever fails
after the commit: a user write whose list refresh fails publishes the user
it wrote. Memory may run ahead of the database only by a write whose own
statement failed: node writes go to memory first, and a failed persist
leaves the change served and unstored until another write of the node, or the
server itself, stores it (`State.behind`). The server tries again within ten
seconds until it can, and once more in an orderly stop, for a few seconds at
most. Only a crash, or a last try that fails too, loses the change: readers saw
it, and its writer was told that it failed. After such a try the log names the
nodes. A server that lost the lock of its database to another one stores nothing
of this. It cannot tell that another one came and went while the lock was lost,
and can then store its older value over a newer one: two servers on one database
are not supported. Every other refused write, such as a login, a user, a key or a policy,
changes nothing: no reader and no restart sees it.
`TestRapidDurableStateFollowsAcknowledgedHistory` holds this.

The one exception is a PostgreSQL connection that breaks at COMMIT while the
database cannot say, within a few seconds or at all, how the write ended
(`db.ErrCommitUnknown`). The rows can then be ahead of memory:

- a login, a new node, a decision on a device or a deletion: the device is in
  doubt (`State.doubts`). Its rows are not written, and its reports are
  refused, until its rows are read again, by its next login or in the
  background as soon as the database answers. Memory then takes what the lost
  write did, if it was stored, and nothing else: a login is published as an
  answered one is, on top of what memory got since. A report or
  control address that comes during a doubt is refused and never stored; the
  client sends it again. One that memory had before the doubt is failed, as if
  its own statement had: it is served, its client gets an error, and it is
  stored after the doubt.
- a decision on a new device that failed to be stored: memory has it, and the
  rows get it before they are read, so that a device which has to wait is not let
  in by an older row. Only a crash before that, or a last try that fails too,
  brings the row's back
- a change of a user: the server waits in the background until the write has
  ended, and reads the users again
- a policy: the write answers an error unless the row can be read and has it.
  The server then waits in the background until the write has ended, and puts
  the stored policy in force, as a restart would
- the end of a user: the server reads in the background whether the user is
  gone, as soon as the database answers, and then does all that a deletion
  does, but for nodes whose row is still there: they had another owner before a
  later deletion of the user. Until then the nodes of the user are served, and no write of them is
  stored
- the deletion of an auth key: it logs nothing in from then on, as a login
  reads the row. If the next read finds it gone, nodes in memory lose it at once
  and the deletion succeeds. Else the deletion answers an error, and the server
  reads in the background, until the write has ended, whether the key is gone:
  the nodes lose it then, and nobody has to repeat the deletion
- a backfill of addresses: the rows are read at once. If the database is still
  away the backfill fails, and the next one gives memory what the rows have.
  Until then another write of the node can put its old addresses back into the
  row, and new addresses that no row got stay taken until a restart

### Maps follow the expiry sweep

A key that expires without a write is rendered unexpired, with its
endpoints, until the expiry sweep or a write to its node applies it: up to
one sweep interval, as elections do. Main renders expiry from the clock at
each render. Here renders never read the clock, so a snapshot renders the
same whenever it is read, and a write to an expired node that changes
nothing else a map shows wakes no viewer ("An offline peer shows its
disconnect time"). A restart applies every due key. A write to the
node's owner writes the node; one moving only metadata no map shows (a
key's user copy, a deleted creator) does not, and applies nothing.

### Reconnect grace

As main: a node is online while any of its sessions polls. When the last ends,
the node stays online for 15 seconds, the time SaaS takes to tell peers a node
left; back before then, it never went offline. An expired or deleted node goes
offline at once. The v0 `connectedToControl` field documents this as "a short
grace".

### Every browser login follows the member rule

On Tailscale, a browser login by an owner or admin of the tailnet may take
over nodes a member's login may not. Headscale has no roles: every browser
login, an administrator's too, takes over only a node its user last logged
in or owns every tag of (`docs/ref/registration.md`, "Log in again on the
same device").

### An admin can turn key expiry on after the tags are gone

As on Tailscale, a login that takes the tags off a node leaves key expiry off,
also after later logins, so the owner of a tag can do this to their own node.
Unlike Tailscale, which answers OK and leaves it off, an admin who turns key
expiry on (`headscale nodes set <node> --expiry 90d`, or v2's
`keyExpiryDisabled: false`) gets it on. See `docs/ref/registration.md`, "Log in
again on the same device".

## Working decisions

### Policy writes

Embedded tests run once against the preparation snapshot, outside the write
lock. Under the lock: If-Match, declared usernames, store, then publish
unchecked. The compile is checked when the write is prepared, against the
snapshot of then. No I/O runs under the graph lock, and a stored row is never
refused, so readers and a restart see only a policy the write puts in force.
Users or nodes that change between prepare and publish count as a change just
after the publish: the text is in force and the world keeps its last good
compile, as after a node write that breaks the compile. Revisit with evidence that Tailscale reruns tests when inventory
changes mid-write.

Main installs first and puts the previous policy back when the store fails.
Here a failed store publishes nothing, so nothing is put back: main's cases
for a policy that cannot be put back (`unrestorablePM`) have no counterpart.
A publish that fails or panics after the store puts the policy before back
in the row, outside the graph lock; when that fails too, `policy_not_stored`
says so until a write or reload succeeds. Writes and reloads read users
from the graph, not the database, so main's "users cannot be read" cases
answer success here.

A request cancelled before its store lands publishes nothing; a store
that commits before the cancellation is read back and stays. Main
(441d598c8) finishes the store after the caller disconnects.

A rewrite that parses to the policy in force (comments, whitespace, key
order) is kept as written (GET, ETag), keeps SSH check approvals and wakes
no one, as on main.

### App values sent compact

A grant's `app` values reach clients without the author's spacing:
`{"role": "ops"}` is sent as `{"role":"ops"}`. Filter chunks are named by
these bytes, so respacing a policy would otherwise rename them. Main sends
values as written.

### Empty tags use live inventory

Policy tests resolve selectors to node addresses, so assertions on a declared
tag with no nodes differ from Tailscale in six guarded cases
(`TestACLAssertionsForAnUnusedTag`). Revisit if tests should see declared
identities absent from inventory.

### A stale logout answers its key expired

A logout naming a node key that no node of its machine holds any more, as another
registration replaced it or its node was deleted, changes nothing and answers
`NodeKeyExpired`. A key that a login moved to another node of the machine is held:
the logout ends that node. Main keeps a registration under a new key too.

### A login does not wait for a delete

A delete drops the row before the graph node. A login that chose the node
between the two finds no row to write, takes the node out of the graph, as the
delete does next, and chooses again (`State.takeOver`). Main makes the delete
hold the machine's registration lock instead.

### Only a client's updates report its node

Of what a stream request says of its node, only the capability version is
stored. An older request can therefore undo a newer one only as an update the
client gave up on, which `UpdateNodeFromMapRequest` refuses. Main stores what
the stream of a client that has sent no update reports.

### No policy test reruns

A policy write runs its tests once, against the snapshot it was prepared on
(see Policy writes). The `CHANGELOG.md` line from the old graph saying tests
rerun up to three times was dropped as untrue.

### Unreduced app grants to `*` name every address

An app grant to `*` writes its `CapGrant` with `0.0.0.0/0` and `::/0` in the
unreduced filter; main (0fde6b0d9) writes tailnet prefixes and approved
subnets. Per-node reduction makes the served filters identical in all four
modes; only the unreduced filter, `DebugFilter` and matcher keys differ.

### Policy cache tests replaced by scratch oracles

Main's `TestInvalidateAutogroupSelfCache` and `TestInvalidateGlobalPolicyCache`
test caches graph does not have. `TestRapidPipelineIncrementalMatchesScratch`
(`policy/v2`), `TestRapidWorldMatchesScratchWorld` and
`TestPolicyCachesSurviveStaleView` (`state`) cover the same staleness.

### Lock order

Outermost first: registration, `policyMu`, `ownersMu`,
`userUpdateMu`, `usersMu`, admission, rows, NodeKey claim, the graph lock;
leaf locks are listed in the comment at `ownersMu` in
`hscontrol/state/state.go`. A fresh
node's claim is released before name repair, which can wait on the row lock
(`TestFreshNodeClaimEndsBeforeNameRepair`).
Test binaries hold every named lock to this order, and every database
statement to running outside the graph lock and every leaf lock: those guard
memory only, and a statement under one stalls each holder
(`hscontrol/lockorder`). Benchmarks are not held to it.

PostgreSQL also locks rows. A write of several nodes locks them by ID. The
delete of a user locks the user, then nodes, then keys; the delete of a key
nodes, then the key (`TestKeyAndUserDeleteLockOrder`).
TODO: a login does not keep that order. It locks its node before its user, by
the foreign key, and a pre-approved key before the device's other nodes. Only a
login that takes the node key of another node locks all nodes of the device
first. Only a delete of a user or key can wait in the other
direction, and `ownersMu` keeps every delete out while a login runs; two logins
of one device wait for its registration lock. A delete that runs without
`ownersMu`, or a second process on the database, needs the login to follow the
order first.

### Deliver reported endpoint changes

Main suppressed STUN-only changes and endpoint removals. Graph publishes every
changed endpoint set and lets streams coalesce to the latest snapshot. Equal
sets wake nobody; a fast-draining stream can see more updates than on main.
Not yet measured against main under STUN churn.

### Whole peers for mixed endpoint and DERP updates

Tailscale v1.86 to v1.94 can lose one magicsock mutation when a patch carries
both fields. Affected streams get the whole peer; others keep the patch.

### A device whose tags are refused has a view of its own

It sees what its user may see, but nobody sees it as that user's. Each write that
changes who may see whom computes one more view for it, some tens of
microseconds. No cache: the device is also expired, so there are never many.

### A start stores the names it repairs

Main gives nodes with one name another in memory only. The name a device was served
must not depend on which other device is deleted before the next start
(`TestStartPartsSharedNames`).

### A name is taken as long as a row may have it

A renamed node whose row is not written yet keeps its old name from others, and a login
keeps the name it chose until its write has ended. Another node gets a suffix, or a
rename is refused, though no node shows that name. Else two rows can have one name, and
the next start renames a node (`TestNameIsHeldUntilTheRowHasTheNext`).

Only the writer of the graph changes the held names, so a join takes a turn of it. A
concurrent map that a join claims a name in, before it looks for it in a snapshot, saves
the turn but has a hole: a join that claims the old name just before a rename finds it
free after, while the row of the renamed node still has it.

### Reserve the capability-source namespace

Policy-authored capabilities under `https://headscale.net/cap/src/` are
rejected in both modes, so a colliding stored policy prevents startup either
way.

### Graph metrics replace queue metrics

`headscale_nodestore_*` and `headscale_mapper_changes_dropped_total` are
retired. `headscale_world_commits_total` counts publications and
`headscale_mapresponse_generated_total` counts renders per session.
Dashboards and alerts may need revision.

### HTTPS setting from the frozen DNS view

The v2 settings endpoint reads the certificate toggle from the graph DNS
snapshot, not from mutable startup config.

### Cold start is an open performance question

First maps from a cold hub cost more than main's per-session full map
(about 2x time and allocations at 1000 nodes), paid once per class. Warm
operations are faster. Revisit with a restart-storm benchmark on a quiet host.
