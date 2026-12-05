#!/bin/sh
# Print the Squid version offered by the Alpine release behind the base image.
# Fails unless every published architecture offers that same version.
set -eu

BASE_IMAGE="${BASE_IMAGE:-alpine:3}"
ARCHES="x86_64 x86 aarch64 armv7 armhf riscv64 ppc64le s390x"

release=$(docker run --rm --pull always "$BASE_IMAGE" cat /etc/alpine-release)
branch="v${release%.*}"

index=$(mktemp)
trap 'rm -f "$index"' EXIT

version=""
for arch in $ARCHES; do
    curl --proto "=https" --tlsv1.2 -sSfL --retry 3 -o "$index" \
        "https://dl-cdn.alpinelinux.org/alpine/${branch}/main/${arch}/APKINDEX.tar.gz"
    found=$(tar -xzOf "$index" APKINDEX | awk '/^P:/{p=($0=="P:squid")} p && /^V:/{print substr($0,3)}')

    if ! printf '%s\n' "$found" | grep -Eq '^[0-9]+(\.[0-9]+)+-r[0-9]+$'; then
        echo "No valid Squid version for $arch in Alpine $branch" >&2
        exit 1
    fi
    if [ -n "$version" ] && [ "$found" != "$version" ]; then
        echo "Squid version differs across architectures: $arch has $found, expected $version" >&2
        exit 1
    fi
    version="$found"
done

echo "$version"
