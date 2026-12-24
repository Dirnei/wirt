# Design

## Context

Wirt runs as a container on the WireGuard server with host networking and `NET_ADMIN`, next to the
WireGuard interface `wg0` that `wg-quick` brings up from an Ansible template. That template
holds the peers `gateway` (site gateway) and `desktop`; Wirt must never disturb them. The
deployment, the firewall per profile range, `profiles.json` and the
`PostUp = wg addconf <peer file>` line come from the server's
Ansible repository, which also defines the file format used here. Wirt listens on
`10.8.0.1:8080`, reached only from tunnel devices whose profile grants it.

The stack is decided: Go, `wgctrl`, stdlib `net/http`, `html/template` with htmx, SQLite via
`modernc.org/sqlite` (no cgo), `skip2/go-qrcode`, bcrypt, a multi-stage build into
`gcr.io/distroless/static`.

## Goals / Non-Goals

**Goals:**
- A single static binary with everything embedded (templates, htmx, CSS).
- Peer changes that cannot touch foreign peers, provably by test.
- Small enough to read in an afternoon.

**Non-Goals:**
- Editing profiles, grants or firewall rules.
- Several WireGuard interfaces or servers.
- Writing through the API.
- TLS; the tunnel carries the traffic.
- Devices that bring their own public key.

## Decisions

**Layout.** One module, `cmd/wirt` (flags, subcommands `serve` and `check-profiles`), and
packages under `internal/`: `profiles` (load and validate), `store` (SQLite, migrations),
`devices` (rules: allocation, profile limits, use cases), `wg` (the WireGuard port and its
netlink adapter), `peerfile`, `web` (handlers, templates, sessions), `api`. `devices` depends on
interfaces from `store` and `wg`, so it is tested with fakes.

**`profiles.json`, version 1.** `server` (`interface`, `address`, `network`, `endpoint`),
`reserved` (addresses of Ansible peers), `profiles[]` (`name`, `description`, `range`,
`allowedIPs`, `dns`, `mtu`). Unknown fields are an error, so a typo in Ansible fails loudly.
Validation: CIDRs parse, ranges inside `network`, no range overlaps another, the server address
or a reserved address, unique names. Device check: every stored device's profile exists and
its address is in the range. `serve` runs both and exits on failure; `check-profiles --profiles
<file> --data <dir>` runs both and exits; with no database file it checks only the file and
opens nothing (it must not create a database). The file is read at start only; Ansible
restarts Wirt when it changes. Considered: reloading on change, which adds a watcher for a file
that changes a few times a year.

**Only the owner logs in.** Decided with the user: admins log in, users are records without
a login. Self-service (per-user passwords, a role that sees only its own devices, the `wirt`
grant for `home`) was considered and left out; admins are kept apart from users
in the data model, so it can be added later without a migration of users.

**Data model.** Tables `admins` (name, bcrypt hash), `sessions` (hash of token, admin, expiry,
CSRF token), `users` (name), `user_profiles` (user, profile; no rows means no limit),
`devices` (user, name, profile, address, public key, encrypted private key, state `active` or
`removing`, `config_changed`, created). Unique: user name; (user, device name); address;
public key. Schema migrations are numbered SQL files embedded in the binary, applied at start.
SQLite in WAL mode with one connection pool and `busy_timeout`, so `check-profiles` can read
while `serve` runs.

**Address allocation** walks the profile's range from its first address and takes the first
one that is no device's, not the server's, not reserved, and not the network's first or last
address; inside the transaction that inserts the device, so two requests cannot get the same
address (the unique index backs it).

**Keys.** `wgtypes.GeneratePrivateKey` per device. The private key is sealed with AES-256-GCM
under `WIRT_SECRET_KEY` (32 bytes, base64), with the device id as additional data; the server's
public key is read from the interface when a config is built. Considered: showing the config
once and storing only the public key, which is safer but means a new key every time the owner
needs the QR code again for a phone.

**The WireGuard port only knows add-or-update and remove.**

```go
type WireGuard interface {
    Device() (Server, error)                         // public key, listen port, peers
    UpsertPeer(key wgtypes.Key, ip netip.Addr) error // ReplaceAllowedIPs on this peer only
    RemovePeer(key wgtypes.Key) error
}
```

The netlink adapter builds every `wgtypes.Config` with `ReplacePeers: false` and exactly one
`PeerConfig`; nothing else in the code calls `wgctrl`. The test fake records each `Config` it
would have sent and the tests fail on `ReplacePeers: true` or on a removal of a key that is not
a removed Wirt device, over a scripted run of add, move, renew, remove and start with foreign
peers present. Considered: computing a full desired peer list and replacing it, the natural
`wgctrl` style, which would drop `gateway` and `desktop`.

**Order of a change.** Database transaction first (device row, or state `removing`), then the
peer change, then commit, then the peer file. If the peer change fails, the transaction rolls
back and the error is shown. A removal commits `removing`, removes the peer, then deletes the
row; at start, rows in `removing` are finished. A renewal upserts the new key, then removes the
old one. Start-up reconciliation: upsert every active device's peer; log, not touch, any peer
on the interface whose key is unknown.

**Peer file.** `<data>/peers.conf`: one `[Peer]` per active device with a comment
`# wirt <user>/<device>`, `PublicKey`, `AllowedIPs = <address>/32`. Written to a temporary file
in the same directory, `fsync`, mode 0600, `rename`. Rewritten after every change and once at
start.

**Device config.** `[Interface]` with `PrivateKey`, `Address = <address>/32`, `DNS`, `MTU`;
`[Peer]` with the server's public key, `Endpoint`, `AllowedIPs` = the profile's `allowedIPs`,
`PersistentKeepalive = 25`. Download as `<device>.conf`, the name reduced to the characters
`wg-quick` accepts and to 15 characters. The QR code is a PNG of the same text, served with
`Cache-Control: no-store`.

**Web.** Server-rendered pages: users, a user's devices, a device (config, QR, status),
profiles. htmx for adding, moving and removing without full reloads; every page works as a
plain form too. Session cookie `wirt_session`: 32 random bytes, stored as a SHA-256 hash, 12 h
sliding expiry, `HttpOnly`, `SameSite=Strict`, `Secure` when `WIRT_COOKIE_SECURE=true`. Every
non-GET request needs the session's CSRF token (form field or `X-CSRF-Token`, which htmx sends
from a meta tag). Failed logins are counted per client address in memory: after five within a
minute, that address waits five minutes.

**API.** `GET /api/v1/users`, `/api/v1/devices`, `/api/v1/devices/{id}`, `/api/v1/profiles`,
JSON, `Authorization: Bearer <WIRT_API_TOKEN>` compared in constant time. Device status comes
from one `Device()` call per request.

**Configuration** by environment: `WIRT_LISTEN` (default `10.8.0.1:8080`), `WIRT_INTERFACE`
(else from the profiles file), `WIRT_PROFILES` (default `/etc/wirt/profiles.json`),
`WIRT_DATA` (default `/data`), `WIRT_SECRET_KEY`, `WIRT_ADMIN_NAME` (default `admin`),
`WIRT_ADMIN_PASSWORD`, `WIRT_API_TOKEN`, `WIRT_COOKIE_SECURE`. Logs are `log/slog` JSON on
stdout.

**Image.** `golang` build stage with `CGO_ENABLED=0`, `-trimpath`, version via `-ldflags`;
final stage `gcr.io/distroless/static-debian12` running as root, because `NET_ADMIN` from the
container's capability set applies to root only, and the compose file drops every other
capability. Built for `linux/amd64` and pushed as `$WIRT_IMAGE:<version>` by
`scripts/release.sh` with the registry's admin login. Considered: the `nonroot` variant with
file capabilities, which distroless cannot set without a shell.

## Risks / Trade-offs

- [A bug calls `wgctrl` with `ReplacePeers`] → One adapter is the only caller, and the fake
  test fails on it; a manual check on a test interface before the first deploy.
- [Wirt's key lost] → Device configs cannot be shown again; devices still work, keys can be
  renewed. The key lives in the deployment's vault.
- [SQLite file corrupt] → It is small; the role's data directory is in the server backup, and the
  peer file still restores the peers.
- [Plain HTTP] → Only reachable inside the tunnel; `SameSite=Strict` and CSRF tokens.
- [In-memory login throttle resets on restart] → Acceptable for a tunnel-only UI.

## Migration Plan

New application, nothing to migrate in this repository. Moving the existing peers into Wirt is
part of the server's deployment.

## Open Questions

- The Go module path depends on where the repository will be hosted; decided at task 1.1.
