#!/usr/bin/env bash
# Runs Wirt locally against an in-memory WireGuard interface, with the sample profiles.
# Development values only; nothing here is used on the server.
set -euo pipefail
cd "$(dirname "$0")/.."

export WIRT_LISTEN="${WIRT_LISTEN:-127.0.0.1:8080}"
export WIRT_PROFILES="${WIRT_PROFILES:-testdata/profiles.json}"
export WIRT_DATA="${WIRT_DATA:-.dev-data}"
export WIRT_SECRET_KEY="${WIRT_SECRET_KEY:-ZGV2LW9ubHktc2VjcmV0LWtleS0zMi1ieXRlcy0hISE=}"
export WIRT_API_TOKEN="${WIRT_API_TOKEN:-dev-api-token}"

# Other commands use the same settings, for example: scripts/dev.sh setup-admin
if [[ $# -gt 0 ]]; then exec go run ./cmd/wirt "$@"; fi

[[ -f "$WIRT_DATA/wirt.db" ]] || go run ./cmd/wirt setup-admin
exec go run ./cmd/wirt serve --fake-wg
