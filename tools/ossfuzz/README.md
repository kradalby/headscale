# Property tests on OSS-Fuzz

`project.yaml`, `Dockerfile` and `build.sh` are drafts for
[OSS-Fuzz](https://google.github.io/oss-fuzz/). Nothing is submitted, and the
contact is a placeholder.

A target is one scenario generator, one level and every judge that fits, run by
`hscontrol/rapidfuzz`. Google asks for many small targets, splits one share of CPU
between them, and drops an input that takes over five seconds: whole servers stay
in the nightly soak.

## Add a target

1. Write `FuzzX` beside the property. Call `rapidfuzz.Run` from a function literal
   inside `f.Fuzz`: the coverage build reads the source and accepts nothing else.
   Hold its case to `rapidfuzz.RequireWhole`.
1. Add it to `build.sh` and raise `MIN_FUZZ` in `.github/workflows/soak.yml`.

The binaries run without the source tree, without `TestMain` (the coverage build has
it), and with most of `testing.T` missing: `Cleanup` runs at once, `Failed` panics.

## Replay a testcase

```bash
go run ./tools/ossfuzz/corpus replay <testcase> hscontrol/graph/testdata/fuzz/FuzzGroupBy
go test ./hscontrol/graph -run 'FuzzGroupBy/<testcase>'
```

Use the revision OSS-Fuzz names: a changed generator reads the same bytes as
another case. The file, committed, is a seed of every `go test`.

## Build as Google does

`build.sh` deletes test files the adapter cannot build, so give it a clone:

```bash
tmp=$(mktemp -d) && git clone . "$tmp/src" && mkdir "$tmp/out"
image=gcr.io/oss-fuzz-base
flags=(--rm --privileged --shm-size=2g --platform linux/amd64 -e FUZZING_ENGINE=libfuzzer
  -e SANITIZER=address -e ARCHITECTURE=x86_64 -e FUZZING_LANGUAGE=go -e PROJECT_NAME=headscale
  -e HELPER=True -e RUN_FUZZER_MODE=interactive -v "$tmp/out:/out")
docker run "${flags[@]}" -v "$tmp/src:/src/headscale" -w /src/headscale \
  $image/base-builder-go:ubuntu-24-04 bash -c '
    printf "#!/bin/bash -eu\nexec ./tools/ossfuzz/build.sh\n" >/src/build.sh
    chmod +x /src/build.sh
    git config --global --add safe.directory "*"
    compile'
docker run "${flags[@]}" $image/base-runner:ubuntu-24-04 \
  run_fuzzer group_by -max_total_time=60
```

For the coverage build, set `SANITIZER=coverage` and use another `out`.
