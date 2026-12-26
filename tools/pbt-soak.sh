#!/usr/bin/env bash
# Soaks the property tests: every property in rotation, fresh seeds, deep
# budgets, several workers, until the time is up or a file named STOP appears
# in the output directory. See hscontrol/policy/policymodel/README.md.
#
# usage: tools/pbt-soak.sh [worktree=.] [hours=8] [workers=6]
# PBT_SOAK_OUT (default <worktree>/pbt-soak) takes results.tsv, fails.log and
# the log of each failed run; PBT_SOAK_BIN takes the test binaries, built once.
# With PBT_SOAK_SMOKE=1 the hours and workers are ignored: every slot of the
# plan runs once, its checks capped (a plain slot at PBT_SOAK_SMOKE_CHECKS,
# default 30, a race slot at a tenth) and -test.short on, so the budget-
# sensitive coverage floors stay out of the way; it proves every deep
# invocation works in a bounded pass.
# The script exits non-zero once any run failed, printing the failed runs' logs.
set -uo pipefail

# Every property is held to the policy audit: an incremental derivation
# that disagrees with a build from scratch fails its test.
export HEADSCALE_DEBUG_POLICY_AUDIT=${HEADSCALE_DEBUG_POLICY_AUDIT:-1}

WT=$(cd "${1:-.}" && pwd) || exit 1
HOURS=${2:-8}
WORKERS=${3:-6}
SMOKE=${PBT_SOAK_SMOKE:-0}
SMOKE_CHECKS=${PBT_SOAK_SMOKE_CHECKS:-30}
SMK_CAP=$SMOKE_CHECKS
OUT=${PBT_SOAK_OUT:-$WT/pbt-soak}
BIN=${PBT_SOAK_BIN:-${TMPDIR:-/tmp}/pbt-soak-bin}
RUN=$BIN/run
mkdir -p "$OUT/fails" "$BIN" "$RUN" "$OUT/ledger"
# What the properties met is counted there, and read at the end.
export HEADSCALE_PBT_LEDGER=$OUT/ledger
END=$(($(date +%s) + HOURS * 3600))

declare -A PKG=(
	[mapper]=hscontrol/mapper [v2]=hscontrol/policy/v2 [state]=hscontrol/state
	[model]=hscontrol/policy/policymodel [scope]=hscontrol/scope [types]=hscontrol/types
	[matcher]=hscontrol/policy/matcher [servertest]=hscontrol/servertest
	[graph]=hscontrol/graph [hscontrol]=hscontrol [apiv0]=hscontrol/api/headscale/v0
	[config]=hscontrol/config [dns]=hscontrol/dns [derp]=hscontrol/derp
)
# Cases per run: by package, unless the test is named. Cheap properties get more.
declare -A DEPTH=([mapper]=2000 [v2]=5000 [state]=5000 [servertest]=1000 [hscontrol]=2000)
declare -A CHECKS=(
	[TestRapidDeliveryConvergesThroughTheClient]=1000 [TestRapidDeliveryConcurrentReportsToSameNode]=500
	[TestRapidDeliveryPolicyFileReplacementHistory]=1000
	# A database file, crash copies and restarts per case.
	[TestRapidDurableStateFollowsAcknowledgedHistory]=1000
	# Cheap, and a record kept by its node is met about once in a thousand.
	[TestRapidCredentialsEnd]=5000
	# A database per case.
	[TestRapidPagedListsWalk]=5000
	[TestRapidChunkDeltaConverges]=50000 [TestRapidChunkEncodingRoundTrips]=50000
	[TestRapidMatcherRouteRangesMatchPrefixes]=50000 [TestRapidBuildPeerMapMatchesPrefixReference]=50000
)
# How often a test is listed: the session properties cost the most per case
# and reach the most code.
declare -A WEIGHT=([TestRapidDeliveryConvergesThroughTheClient]=4 [TestRapidSessionsFollowGeneratedScenarios]=3 [TestRapidHubSessionsConvergeUnderDrawnSchedules]=3)
# -rapid.steps lengthens these; one run in three trades cases for length.
# TestSoakFindsEveryProperty holds the list to every property that takes it.
STEPPED=" TestRapidDeliveryConvergesThroughTheClient TestRapidHubSessionsConvergeUnderDrawnSchedules TestRapidFrontDoorClientsFollowTheModel TestRapidHubHistoryHoldsWhatAClientMayHold TestRapidDNSViewRevisionsFollowTheirRecords TestRapidLogins TestRapidSSHApprovalsFollowThePolicy "
# Built with the race detector as well, a tenth of the cases.
RACED="mapper state servertest graph"

cd "$WT" || exit 1
git rev-parse HEAD >"$OUT/commit"
: >>"$OUT/results.tsv"

for k in "${!PKG[@]}"; do
	[ -x "$BIN/$k.test" ] || go test -c -o "$BIN/$k.test" "./${PKG[$k]}" || {
		echo "build failed: $k"
		exit 1
	}
done
for k in $RACED; do
	[ -x "$BIN/$k.race.test" ] || CGO_ENABLED=1 go test -race -c -o "$BIN/$k.race.test" "./${PKG[$k]}" || {
		echo "race build failed, no race runs: $k"
		RACED=${RACED/$k/}
	}
done

# A slot is test|package|checks|timeout|race.
PLAN=()
add() {
	local n=$1 i
	shift
	for ((i = 0; i < n; i++)); do PLAN+=("$*"); done
}
# TestRapidHAProber skips itself under CI, where soak.yml runs it alone;
# a local soak gives it servertest depth and a race slot like the rest.
for k in "${!PKG[@]}"; do
	tests=$("$BIN/$k.test" -test.list '^TestRapid') || exit 1
	[ "$k" = v2 ] && tests+=$'\nTestProductionShapesReached\nTestReferenceAgreesWithCaptures'
	for t in $tests; do
		c=${CHECKS[$t]:-${DEPTH[$k]:-50000}}
		add "${WEIGHT[$t]:-2}" "$t|$k|$c|90m|"
		case " $RACED " in *" $k "*) add 1 "$t|$k|$((c / 10))|120m|race" ;; esac
	done
done
# These seed themselves from the clock: every run is a fresh seed.
add 3 "TestSidesRandomDifferential|v2|-|60m|"
add 3 "TestFiltersChangedCoversEveryMovedFilter|v2|-|60m|"
add 3 "TestHubSessionsConvergeUnderConcurrency|mapper|-|60m|"
add 1 "TestHubSessionsConvergeUnderConcurrency|mapper|-|60m|race"
# These pin their own seed and run only at 1000 checks or more, so a smoke
# pass skips them.
add 1 "TestScenariosShrinkToSmallCases|graph|1000|30m|"
add 1 "TestMapHistoriesShrinkToSmallCases|graph|1000|30m|"

printf '%s\n' "${PLAN[@]}" | sort -u >"$OUT/plan.txt"
echo "plan: $(wc -l <"$OUT/plan.txt") slots, ${PBT_SOAK_SMOKE:+smoke,}$WORKERS workers, $( [ "$SMOKE" = 1 ] || echo "until $(date -d "@$END" '+%F %H:%M'), ")results in $OUT"

# run_slot runs one slot of the plan, appending its result. A smoke pass
# caps the checks, so a deep invocation is proven without its deep cost.
run_slot() {
	local slot=$1 w=$2 t k checks to race seed log start rc secs f args bin steps mode
	IFS='|' read -r t k checks to race <<<"$slot"
	seed=$(((RANDOM << 45) ^ (RANDOM << 30) ^ (RANDOM << 15) ^ RANDOM))
	log=$RUN/w$w.log
	start=$(date +%s)
	bin=$BIN/$k${race:+.race}.test
	mode=${race:--}
	args=()
	if [ "$checks" != "-" ]; then
		if [[ "$STEPPED" == *" $t "* ]] && ((RANDOM % 3 == 0)); then
			steps=$((60 + RANDOM % 240))
			checks=$((checks * 30 / steps + 1))
			args+=(-rapid.steps="$steps")
			mode=${race:+race,}steps=$steps
		fi
		if [ "$SMOKE" = 1 ]; then
			# A tenth for a race slot: the race build itself is what the
			# smoke proves, not a deep pass through it.
			local cap=$SMK_CAP
			[ "$race" = race ] && cap=$((SMK_CAP / 10))
			checks=$((checks < cap ? checks : cap))
		fi
		args+=(-rapid.checks="$checks" -rapid.seed="$seed" -rapid.nofailfile)
	else
		seed=clock
	fi
	# The front-door property needs real map sessions even in the smoke run.
	if [ "$SMOKE" = 1 ] && [ "$t" != TestRapidFrontDoorClientsFollowTheModel ]; then
		args+=(-test.short=true)
	fi
	(cd "$WT/${PKG[$k]}" && "$bin" -test.run "^${t}\$" -test.count=1 -test.timeout="$to" "${args[@]}" >"$log" 2>&1)
	rc=$?
	secs=$(($(date +%s) - start))
	printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -Is)" "$k" "$t" "$checks" "$seed" "$rc" "$secs" "$mode" >>"$OUT/results.tsv"
	if [ "$rc" != 0 ]; then
		f="$OUT/fails/$(date +%m%d-%H%M%S)-$k-$t-$seed.log"
		# The head holds the verdict, the seed and the drawn case; logs can be huge.
		{
			echo "ran: cd $WT/${PKG[$k]} && $bin -test.run '^${t}\$' -test.count=1 -test.timeout=$to ${args[*]}"
			grep -av '^{' "$log" | head -400
			echo "…"
			tail -60 "$log"
		} >"$f"
		echo "$(date -Is) FAIL $k $t checks=$checks seed=$seed mode=$mode -> $f" >>"$OUT/fails.log"
	fi
}

if [ "$SMOKE" = 1 ]; then
	echo "smoke: $(wc -l <"$OUT/plan.txt") slots, one run each, checks capped at $SMOKE_CHECKS"
	while IFS= read -r slot; do
		run_slot "$slot" smoke
	done <"$OUT/plan.txt"
else
	for ((w = 1; w <= WORKERS; w++)); do
		(
			while [ "$(date +%s)" -lt "$END" ] && [ ! -e "$OUT/STOP" ]; do
				run_slot "${PLAN[RANDOM % ${#PLAN[@]}]}" "$w"
			done
		) &
	done
	wait
fi

FAILED=$(awk -F'\t' '$6 != 0' "$OUT/results.tsv" | wc -l)
echo "soak ended $(date -Is): $(wc -l <"$OUT/results.tsv") runs, $FAILED failed" | tee -a "$OUT/fails.log"
# What was met and never: the generators' work list. A smoke is too short to
# say.
go run ./tools/pbtledger "$OUT/ledger" >"$OUT/ledger.txt"
LEDGER=$?
grep -v 'never met together' "$OUT/ledger.txt"
echo "pairs of values never met: $(grep -c 'never met together' "$OUT/ledger.txt"), listed in $OUT/ledger.txt"
[ "$SMOKE" = 1 ] && LEDGER=0
[ "$FAILED" = 0 ] && exit "$LEDGER"
# A CI log may be all a failed run leaves: show what reproduces it.
find "$OUT/fails" -type f -newer "$OUT/plan.txt" -exec sh -c 'printf "== %s\n" "$1"; cat "$1"' _ {} \;
exit 1
