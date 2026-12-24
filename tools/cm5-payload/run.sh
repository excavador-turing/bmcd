#!/bin/sh
# Run build.sh in a Debian container, so the build needs only Docker.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
# debian:bookworm-slim, by digest
image=debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
docker run --rm -v "$here":/work -w /work "$image" sh -c '
    apt-get update -qq >/dev/null &&
    apt-get install -y -qq --no-install-recommends \
        ca-certificates curl xz-utils zstd cpio fdisk dosfstools mtools >/dev/null &&
    ./build.sh "$@"' sh "$@"
