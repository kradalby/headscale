#!/usr/bin/env bash
# Builds the property fuzz targets in OSS-Fuzz's base-builder-go image.
set -euo pipefail

cd "$(dirname "$0")/../.."

module=github.com/juanfont/headscale
adapter=fc5dc53b9db8a38c394c53d6e439a1410cf8fc19

tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT

# The image's Go is older than go.mod's. The adapter overlays the standard
# library, which it cannot do in the read-only module cache.
export GOTOOLCHAIN=auto
cp -r "$(go env GOROOT)" "$tmp/go"
chmod -R u+w "$tmp/go"
export GOROOT="$tmp/go" PATH="$tmp/go/bin:$PATH" GOTOOLCHAIN=local

# The adapter patches Go's testing package by its text, so its version is
# held, and it is built with the Go it patches.
git init -q "$tmp/adapter"
git -C "$tmp/adapter" fetch -q --depth 1 https://github.com/AdamKorcz/go-118-fuzz-build "$adapter"
git -C "$tmp/adapter" checkout -q FETCH_HEAD
(cd "$tmp/adapter" && CGO_ENABLED=0 GOFLAGS=-mod=mod go build -o "$tmp/bin/go-118-fuzz-build_v2" .)
export PATH="$tmp/bin:$PATH"

mkdir "$tmp/seeds"
CGO_ENABLED=0 go run ./tools/ossfuzz/corpus seeds "$tmp/seeds"
(cd "$tmp/seeds" && zip -q "$tmp/seeds.zip" ./*)

target() {
	local dir=$1 func=$2 name=$3

	# The adapter compiles a directory's tests as one package.
	{ grep -lE '^package \w+_test$' "$dir"/*_test.go || true; } | xargs -r rm

	if [[ $SANITIZER == coverage ]]; then
		compile_native_go_fuzzer_v2 "$module/${dir#./}" "$func" "$name"
	else
		# As compile_native_go_fuzzer_v2 does, but with only our code
		# instrumented, which is some three times faster on the policy.
		# testing.Testing() is false in the adapter's binary; code that
		# asks it must see a test.
		GOFLAGS=-ldflags=-X=testing.testBinary=1 go-118-fuzz-build_v2 \
			-tags gofuzz -include "$module/*" \
			-o "$tmp/$name.a" -func "$func" "$PWD/${dir#./}"
		# shellcheck disable=SC2086 # flags, split on purpose
		$CXX $CXXFLAGS $LIB_FUZZING_ENGINE "$tmp/$name.a" -o "$OUT/$name"
	fi

	cp "$tmp/seeds.zip" "$OUT/${name}_seed_corpus.zip"
}

# OSS-Fuzz keeps a target's corpus and bugs by its name: do not rename one.
target ./hscontrol/graph FuzzGraphHistories graph_histories
target ./hscontrol/graph FuzzMapHistories map_histories
target ./hscontrol/graph FuzzGroupBy group_by
target ./hscontrol/policy/v2 FuzzPolicyServed policy_served
