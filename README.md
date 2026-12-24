# Wirt

A small web UI for the devices of a WireGuard server: users, their devices, a config and QR
code per device. Ansible owns the interface, the firewall and the profiles; Wirt adds and
removes only its own peers.

## Commands

```bash
wirt serve                                           # the web UI
wirt check-profiles --profiles FILE --data DIR       # does FILE fit the stored devices?
wirt version
```

## Settings for `serve`

| Variable | Default | |
|---|---|---|
| `WIRT_LISTEN` | `10.8.0.1:8080` | address to listen on |
| `WIRT_PROFILES` | `/etc/wirt/profiles.json` | profiles file from Ansible |
| `WIRT_DATA` | `/data` | database and `peers.conf` |
| `WIRT_INTERFACE` | from the profiles file | WireGuard interface |
| `WIRT_SECRET_KEY` | required | 32 bytes, base64; encrypts device keys |
| `WIRT_ADMIN_NAME` | `admin` | first admin |
| `WIRT_ADMIN_PASSWORD` | required on first start | first admin's password |
| `WIRT_API_TOKEN` | none | bearer token for `/api/v1/` |
| `WIRT_COOKIE_SECURE` | `false` | `true` behind HTTPS |

## Local run

```bash
scripts/dev.sh        # http://127.0.0.1:8080, admin / dev-password-123, in-memory WireGuard
go test ./...
```

## Release

```bash
WIRT_IMAGE=registry.example.org/wirt scripts/release.sh 0.1.0
```

## License

Copyright (C) 2026 Christian Dirnhofer, [AGPL-3.0](LICENSE)
