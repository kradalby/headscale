#!/usr/bin/env bash
# Checks the newest section of CHANGELOG.md against the rules in
# .agents/skills/changelog/SKILL.md that a pattern can find.
#
# Graph keeps its own section, "## Unreleased", on top of main's changelog:
# it tracks graph's changes, which have no upstream pull request yet, so it
# is spared the link and word rules only those need. Main's newest section,
# below it, is checked in full.
set -euo pipefail

section_n() { awk -v want="$1" '/^## /{n++} n==want{print NR": "$0}' CHANGELOG.md; }

status=0

report() {
    local message=$1 lines=$2
    [[ -z $lines ]] && return
    printf 'changelog: %s\n%s\n' "$message" "$lines" >&2
    status=1
}

newest=1
if [[ $(grep -m1 '^## ' CHANGELOG.md) == '## Unreleased' ]]; then
    newest=2
    graph=$(section_n 1)
    report 'link the pull request, not the issue' \
        "$(grep '/issues/' <<< "$graph" || true)"
    report 'word the changelog does not use' \
        "$(grep -i 'e\.g\.\|pre-auth key\|Tailscale SaaS' <<< "$graph" || true)"
fi

section=$(section_n "$newest")

report 'link the pull request, not the issue' \
    "$(grep '/issues/' <<< "$section" || true)"
report 'entry without a pull request link' \
    "$(awk '/^[0-9]+: ### /{b = $0 ~ /^[0-9]+: ### (BREAKING|Changes)( |$)/} b&&/^[0-9]+: - /&&!/\/pull\//' <<< "$section")"
report 'word the changelog does not use' \
    "$(grep -i 'unreleased\|e\.g\.\|pre-auth key\|Tailscale SaaS' <<< "$section" || true)"
exit "$status"
