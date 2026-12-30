# Draft of projects/headscale/Dockerfile in google/oss-fuzz, which wants
# Google's licence header on it. projects/headscale/build.sh there is one
# line: exec ./tools/ossfuzz/build.sh
FROM gcr.io/oss-fuzz-base/base-builder-go:ubuntu-24-04

RUN git clone --depth 1 https://github.com/juanfont/headscale
COPY build.sh $SRC/
WORKDIR $SRC/headscale
