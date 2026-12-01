#!/bin/sh
# Builds the static upkeep binaries for every platform upkeep runs on, into dist/: upkeep
# (agent and server) and upkeep-agent (the agent only, half the size) for each.
#
#   scripts/build.sh            version from "git describe"
#   scripts/build.sh 0.1.0      version given
#   VERSION=0.1.0 scripts/build.sh
#
# One binary per platform, no C library needed (CGO_ENABLED=0), paths of the build machine
# left out (-trimpath). upkeep is agent and server; upkeep-agent is what the machines that only
# report need, and is installed as /usr/local/bin/upkeep all the same.
set -eu

cd "$(dirname "$0")/.."

version=${1:-${VERSION:-}}
if [ -z "$version" ]; then
	version=$(git describe --tags --always --dirty 2>/dev/null || true)
fi
version=${version:-dev}
version=${version#v}

# GOOS/GOARCH/GOARM and the platform in the files' names.
targets="
linux/amd64//linux-amd64
linux/arm64//linux-arm64
linux/arm/7/linux-armv7
freebsd/amd64//freebsd-amd64
"

mkdir -p dist
built=""
for target in $targets; do
	goos=$(echo "$target" | cut -d/ -f1)
	goarch=$(echo "$target" | cut -d/ -f2)
	goarm=$(echo "$target" | cut -d/ -f3)
	platform=$(echo "$target" | cut -d/ -f4)
	for cmd in upkeep upkeep-agent; do
		name=$cmd-$platform
		echo "building dist/$name ($version)" >&2
		CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch GOARM=$goarm \
			go build -trimpath \
			-ldflags "-s -w -X github.com/valicm/upkeep/internal/version.Version=$version" \
			-o "dist/$name" "./cmd/$cmd"
		built="$built $name"
	done
done

cd dist
# shellcheck disable=SC2086
sha256sum $built >SHA256SUMS
echo
echo "upkeep $version"
for name in $built; do
	printf '%-28s %10s bytes  %5s MiB\n' "$name" "$(wc -c <"$name" | tr -d ' ')" "$(du -m "$name" | cut -f1)"
done
