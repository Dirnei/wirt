# Tasks

## 1. Module and scaffolding

- [x] 1.1 Ask the user for the module path (where the repository will be hosted), then `go mod init`, add `cmd/wirt/main.go` with subcommands `serve` and `check-profiles` as stubs, `.gitignore` and `.editorconfig`; verify `go build ./...` and `go vet ./...` pass
- [x] 1.2 Add the dependencies (`wgctrl`, `modernc.org/sqlite`, `skip2/go-qrcode`, `golang.org/x/crypto`) at their current releases and vendor htmx into `internal/web/static/` with its version in a comment; verify `go mod tidy` leaves no diff and `CGO_ENABLED=0 GOOS=linux go build ./cmd/wirt` succeeds

## 2. Profiles

- [x] 2.1 Implement `internal/profiles`: strict JSON decoding (unknown fields rejected, `version: 1`), validation of ranges, overlaps, server and reserved addresses, unique names; verify table tests cover every scenario of the `profiles` spec on file content, with messages that name the profile or address
- [x] 2.2 Add a sample `testdata/profiles.json` matching a typical setup (owner and home, reserved `.2` and `.10`), and `testdata/profiles-guest.json` with a third, test-only profile `guest` for tests that need more than one limited profile; verify both load in a test

## 3. Store

- [x] 3.1 Implement `internal/store` with embedded numbered migrations for the tables in design.md, WAL mode and `busy_timeout`, and an open mode that refuses to create a missing database; verify tests on a temp directory: migrations apply twice without error, unique constraints reject duplicates, read-only open of a missing file fails without creating it
- [x] 3.2 Implement the device check (profile exists, address in range) over stored devices and wire `check-profiles --profiles --data`; verify tests for removed profile, shrunk range, grown range and no database, and that exit codes match the spec

## 4. Devices

- [x] 4.1 Implement key sealing (AES-256-GCM, device id as additional data, key from `WIRT_SECRET_KEY`); verify a test that the stored blob does not contain the key, a wrong key fails to open it, and startup fails without `WIRT_SECRET_KEY`
- [x] 4.2 Implement users, allowed profiles and devices in `internal/devices` against the store and a `WireGuard` interface: create, rename, delete (refused with devices), limits (refused when a device breaks them), add with address allocation, move to another profile, renew keys, remove; verify unit tests for every scenario of the `devices` spec, including a full range and a freed address
- [x] 4.3 Implement config rendering and the QR code; verify a golden-file test of a config, that the file name is reduced to `wg-quick`'s rules, and that decoding the QR PNG (test-only decoder) gives the same text

## 5. Peers

- [x] 5.1 Implement the netlink adapter in `internal/wg` with only `Device`, `UpsertPeer` and `RemovePeer`, each sending one `PeerConfig` with `ReplacePeers: false`; verify by a test on the config builder that `ReplacePeers` is false and exactly one peer is named
- [x] 5.2 Implement the order of changes and start-up reconciliation from design.md in `internal/devices`; verify with the recording fake, which starts with two foreign peers (`gateway`, `desktop`), that a run of start, add, move, renew and remove never sends `ReplacePeers: true`, never removes or changes a foreign peer, logs the foreign peers once, and that a failing fake leaves database and peer file unchanged
- [x] 5.3 Implement `internal/peerfile` (temp file, fsync, mode 0600, rename) and call it after each change and at start; verify tests that the file holds exactly the active devices, parses as WireGuard config (`[Peer]`, `PublicKey`, `AllowedIPs`), and that an interrupted write leaves the old file
- [x] 5.4 Verify interrupted removal: a test with a device in state `removing` at start ends with the peer removed and the row gone

## 6. Access

- [x] 6.1 Implement admins, bootstrap from `WIRT_ADMIN_NAME`/`WIRT_ADMIN_PASSWORD`, bcrypt, sessions with hashed tokens, sliding expiry and logout; verify tests for first start, later start with another password, logout, and expired sessions
- [x] 6.2 Implement CSRF tokens and the login throttle; verify `httptest` tests that a POST without the token changes nothing, and that the sixth failed login within a minute is refused even with the right password
- [x] 6.3 Implement the API (`/api/v1/users`, `/devices`, `/devices/{id}`, `/profiles`) with the bearer token, and `/healthz`; verify `httptest` tests for 200 with the token, 401 without or with a wrong one or none configured, no private key or config in any response, and 503 from `/healthz` when the fake interface is missing

## 7. Web UI

- [x] 7.1 Build the pages (login, users, a user's devices, a device with config download, QR and status, profiles) with `html/template` and htmx, embedded with `embed`, working also as plain forms; verify `httptest` tests for each page's status and key content, and a manual check in a browser against a local run with the fake interface
- [x] 7.2 Add a `--fake-wg` flag for local development that uses the in-memory WireGuard; verify `go run ./cmd/wirt serve --fake-wg` starts on Windows with the sample profiles and the whole flow (add user, device, download, QR, remove) works in a browser

## 8. Image and release

- [x] 8.1 Add the multi-stage `Dockerfile` (build with `CGO_ENABLED=0`, `-trimpath`, version via `-ldflags`; final `gcr.io/distroless/static-debian12`) and `.dockerignore`; verify `docker build` succeeds, the image is under 30 MB, and `docker run --rm <image> check-profiles --profiles /testdata/profiles.json --data /tmp/none` (sample copied in a test stage) exits 0
- [ ] 8.2 Add `scripts/release.sh <version>` that builds for `linux/amd64`, tags `$WIRT_IMAGE:<version>` and pushes; verify by a dry run that prints the commands, then, after the user's go-ahead, a real push and a `docker pull` of that tag
- [x] 8.3 Write a short README: what Wirt is, the environment variables, `serve` and `check-profiles`, local run with `--fake-wg`, release; verify each command in it runs as written

## 9. On a real interface

- [x] 9.1 On a Linux machine or VM with WireGuard (not the live server), create `wg-test` with two hand-made peers, run the image with `--network host --cap-drop ALL --cap-add NET_ADMIN`, add, move, renew and remove devices; verify with `wg show wg-test` after each step that the two hand-made peers are unchanged, and that `wg-quick down/up` with `PostUp = wg addconf` of the peer file restores Wirt's peers

## Workflow follow-up

- Deploying happens outside this repository; archive this change after that deploy is verified, with `--skip-specs`: its specs are already in the main specs, and `setup-admin-totp` changes them.
