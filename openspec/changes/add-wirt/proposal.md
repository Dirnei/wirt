# Wirt: a small web UI for WireGuard devices

## Why

The WireGuard server serves a handful of phones and laptops. Each
new device is an edit in the Ansible repository, a play run and a config copied over SSH. Wirt lets
the owner add a device in a browser, hand over its config or QR code at once, and remove it
again, while Ansible keeps owning the network: the interface, the firewall and the profiles.

## What Changes

New application, written in Go, in this repository:

- **Users and devices**: people who have WireGuard devices, each with any number of devices.
  A device has exactly one profile and an address Wirt picks from that profile's range. A user
  can be limited to a set of profiles.
- **Profiles** are read from `profiles.json`, written by Ansible and read-only for Wirt. Wirt
  does not start when the file is missing or invalid, or when a stored device no longer fits
  it. The same check is a command (`wirt check-profiles`) the play runs before it changes
  profiles.
- **Device configs**: a ready WireGuard config per device, as a download and as a QR code.
- **Live peers**: adding, changing and removing a device changes the server's peers at once,
  touching only Wirt's own peers, never the ones Ansible configures. Wirt writes its peers to a
  file in WireGuard format that the server loads with `wg addconf` when it starts.
- **Login** for the owner, with a password and a session cookie.
- **JSON API**, read-only, with a token, for a dashboard to show devices and their state later.
- **Container image**: a static binary in a distroless image, pushed to
  the owner's registry.

## Capabilities

### New Capabilities

- `profiles`: reading and checking the profiles Ansible hands over, and refusing to run on a
  file that does not fit the stored devices.
- `devices`: users, their devices, address assignment, profile rules, configs and QR codes.
- `peer-sync`: keeping the WireGuard server's peers and the peer file in step with Wirt's
  devices, without touching other peers.
- `access`: who can use the web UI and the API, and how they prove it.

### Modified Capabilities

None; this is the first change.

## Impact

- New repository content: Go module, HTML templates with htmx, SQLite schema, Dockerfile, tests.
- Dependencies: `golang.zx2c4.com/wireguard/wgctrl`, `modernc.org/sqlite`,
  `github.com/skip2/go-qrcode`, `golang.org/x/crypto/bcrypt`, htmx (vendored).
- Deployed by an Ansible role, which also
  defines `profiles.json` and the `PostUp` that loads the peer file.
- Only the owner logs in; users have no login of their own (decided, see design.md).
