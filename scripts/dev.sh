#!/usr/bin/env bash
# Runs Wirt locally against an in-memory WireGuard interface, with the sample profiles.
# Development values only; nothing here is used on the server.
set -euo pipefail
cd "$(dirname "$0")/.."

export WIRT_LISTEN="${WIRT_LISTEN:-127.0.0.1:8080}"
export WIRT_PROFILES="${WIRT_PROFILES:-testdata/profiles.json}"
export WIRT_DATA="${WIRT_DATA:-.dev-data}"
export WIRT_SECRET_KEY="${WIRT_SECRET_KEY:-ZGV2LW9ubHktc2VjcmV0LWtleS0zMi1ieXRlcy0hISE=}"
export WIRT_ADMIN_NAME="${WIRT_ADMIN_NAME:-admin}"
export WIRT_ADMIN_PASSWORD="${WIRT_ADMIN_PASSWORD:-dev-password-123}"
export WIRT_API_TOKEN="${WIRT_API_TOKEN:-dev-api-token}"

exec go run ./cmd/wirt serve --fake-wg
