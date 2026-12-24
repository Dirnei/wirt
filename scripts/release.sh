#!/usr/bin/env bash
# Builds Wirt's image and pushes it to the registry.
#   scripts/release.sh [--dry-run] <version>
# WIRT_IMAGE is the image name without tag, e.g. registry.example.org/wirt; log in to that
# registry first.
set -euo pipefail
cd "$(dirname "$0")/.."

dry=""
if [[ "${1:-}" == "--dry-run" ]]; then
  dry=1
  shift
fi
version="${1:?usage: scripts/release.sh [--dry-run] <version>}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "version must look like 1.2.3, got $version" >&2
  exit 2
fi
image="${WIRT_IMAGE:?set WIRT_IMAGE, e.g. registry.example.org/wirt}:$version"

run() {
  echo "+ $*"
  if [[ -z "$dry" ]]; then "$@"; fi
}

run go test ./...
run docker build --platform linux/amd64 --build-arg "VERSION=$version" -t "$image" .
run docker push "$image"
if [[ -n "$dry" ]]; then echo "dry run, nothing built or pushed"; else echo "pushed $image"; fi
