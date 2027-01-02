#!/usr/bin/env bash
# Runs every property (TestRapid*) at a budget and judges the run the way
# the nightly soak does, so a pull request meets the soak's rules at a
# budget it can afford, and the nightly and the pull request paths cannot
# drift apart. See hscontrol/policy/policymodel/README.md.
#
# usage: tools/soak-guard.sh run <checks> <ha-checks> <timeout>
#        tools/soak-guard.sh judge <go test -json stream>
# run writes properties.json, properties.log and outcomes.txt to the
# current directory, then judges them. MIN_PROPERTIES (default 0) is the
# floor of properties found; HA (default TestRapidHAProber, empty for
# none) is the property that must run although it skips under CI.
# RUNTIME=rewind runs each package in a Rewind VM (nix/rewind) at a
# smaller budget, over the packages packages.txt lists, else every
# package holding a property.
#
# Green is not enough: a property passes go test when it, or one of its
# subtests, skipped, or when Rapid ran no check, and the HA run passes when
# its -run matched nothing. Each property must pass and skip nothing; each
# leaf test must log a Rapid "OK, passed N tests" with N > 0, itself or
# through the nearest ancestor that logged one (a check may run subtests),
# so a sibling's checks never count.
set -uo pipefail

HA=${HA-TestRapidHAProber}
MIN_PROPERTIES=${MIN_PROPERTIES:-0}
# The soak holds every property to the policy audit: an incremental
# derivation that disagrees with a build from scratch fails its test.
export HEADSCALE_DEBUG_POLICY_AUDIT=${HEADSCALE_DEBUG_POLICY_AUDIT:-1}

judge() {
	jq -Rr 'fromjson? | select(.Test) | "\(.Package) \(.Test)" as $t |
		if .Action == "output" then (.Output | capture("\\[rapid\\] OK, passed (?<n>[0-9]+) tests")? | "\($t) rapid \(.n)")
		elif .Action == "pass" or .Action == "fail" or .Action == "skip" then "\($t) \(.Action)"
		else empty end' "$1" >outcomes.txt
	awk -v min="$MIN_PROPERTIES" -v ha="$HA" '
		{
			t = $1 " " $2; split($2, p, "/")
			if ($3 == "rapid") { draws[t] += $4; logged[t] = 1; next }
			seen[t] = 1
			if ($2 == p[1]) got[t] = got[t] " " $3
			else if ($3 == "skip") { printf "::error::%s: skipped\n", t; bad = 1 }
		}
		END {
			# Package paths hold slashes too: walk the test name alone.
			for (t in seen) { split(t, k, " "); s = k[2]; while (sub(/\/[^\/]*$/, "", s)) parent[k[1] " " s] = 1 }
			for (t in seen) {
				if (t in parent) continue
				split(t, k, " "); s = k[2]
				while (!((k[1] " " s) in logged) && sub(/\/[^\/]*$/, "", s)) {}
				a = k[1] " " s
				if (!(a in logged) || draws[a] < 1) { printf "::error::%s: passed with no Rapid check run\n", t; bad = 1 }
			}
			for (t in got) {
				n++
				if (got[t] != " pass") { printf "::error::%s:%s\n", t, got[t]; bad = 1 }
				if (t ~ (" " ha "$")) hagot = 1
			}
			if (ha != "" && !hagot) { printf "::error::%s did not run\n", ha; bad = 1 }
			printf "properties: %d (floor %d)\n", n, min
			if (n < min) { print "::error::fewer properties than the floor; a rename dropped some"; bad = 1 }
			exit bad
		}' outcomes.txt
}

case "${1:-}" in
judge)
	judge "$2"
	;;
run)
	checks=$2 hachecks=$3 timeout=$4
	testcmd=(go test)
	packages=(./...)
	if [[ ${RUNTIME:-native} == rewind ]]; then
		# Virtual time can advance slowly during CPU-bound checks.
		testcmd=(nix run .#rewind-test --)
		checks=10 hachecks=5
		# A VM per package: start none for packages with no property.
		if [[ ! -s packages.txt ]]; then
			go test -list '^TestRapid' -run '^$' ./... |
				awk '/^TestRapid/ { found = 1 } /^ok/ { if (found) print $2; found = 0 }' >packages.txt
		fi
		mapfile -t packages <packages.txt
	fi
	# HA skips under CI: a check takes ~20 s and each keeps its server's
	# files until the test ends, so it runs beside the rest with CI unset
	# and a budget of its own.
	env -u CI -u GITHUB_RUN_ID RAPID_CHECKS="$hachecks" "${testcmd[@]}" -json -count=1 -timeout="$timeout" -run "^$HA\$" "${packages[@]}" >ha.json 2>&1 &
	ha=$!
	RAPID_CHECKS=$checks "${testcmd[@]}" -json -count=1 -timeout="$timeout" -run '^TestRapid' -skip "^$HA\$" "${packages[@]}" >rest.json 2>&1
	status=$?
	wait "$ha" || status=1
	cat rest.json ha.json >properties.json

	jq -Rrj 'fromjson? | .Output // empty' properties.json >properties.log
	grep -aE '^(ok|FAIL|--- (FAIL|SKIP))|\[rapid\]|To reproduce' properties.log || true
	if ((status)); then
		exit "$status"
	fi

	judge properties.json
	;;
*)
	sed -n '2,/^set/p' "$0" | sed '$d'
	exit 2
	;;
esac
