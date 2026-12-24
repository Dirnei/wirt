# Wirt

A small web UI for the devices of a WireGuard server. Add a device, scan its QR code or download
its config, see whether it is connected, and take its access away again.

![The device overview](docs/devices.png)

- **Your existing setup stays.** Wirt works on an interface you already have and only ever touches
  the peers it added itself.
- **Profiles** decide which addresses a device gets and which networks it reaches.
- **One container**, with a SQLite database and no other services.

Only admins log in. The people whose devices you manage don't need an account.

## Install

You need a Linux server with a working WireGuard interface and Docker.

**1. Describe your network** in `profiles.json`:

```json
{
  "version": 1,
  "server": {
    "interface": "wg0",
    "address": "10.8.0.1",
    "network": "10.8.0.0/24",
    "endpoint": "vpn.example.org:51820"
  },
  "reserved": ["10.8.0.2", "10.8.0.3"],
  "profiles": [
    {
      "name": "home",
      "description": "The home network",
      "range": "10.8.0.64/26",
      "allowedIPs": ["192.168.10.0/24"],
      "dns": ["192.168.10.53"],
      "mtu": 1280
    }
  ]
}
```

- `reserved`: the addresses of **all peers you already have**, so Wirt never hands them out.
- `range`: the addresses for devices with this profile. Ranges must not overlap each other or a
  reserved address.
- `allowedIPs`: what a device sends through the tunnel. This is not a firewall; limit what a range
  may reach with your firewall rules.
- `description`, `dns` and `mtu` are optional.

Wirt reads the file at start, so restart it after a change.

**2. Load Wirt's devices with the interface.** Add this to the `[Interface]` section of `wg0.conf`,
so they come back after a restart:

```ini
PostUp = [ ! -f /opt/wirt/data/peers.conf ] || wg addconf %i /opt/wirt/data/peers.conf
```

**3. Create the key** that encrypts the devices' private keys, and keep a copy of it. Without it, Wirt
can't show the configs of existing devices any more.

```bash
umask 077
echo "WIRT_SECRET_KEY=$(openssl rand -base64 32)" > wirt.env
```

**4. Start it** with this `compose.yaml`:

```yaml
services:
  wirt:
    image: ghcr.io/dirnei/wirt:latest
    network_mode: host
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    read_only: true
    restart: unless-stopped
    env_file: wirt.env
    volumes:
      - /opt/wirt/data:/data
      - ./profiles.json:/etc/wirt/profiles.json:ro
```

**5. Set up your login.** This asks for a password and shows a QR code for your authenticator app. With
Yubico Authenticator, the secret stays on your YubiKey.

```bash
docker compose exec wirt /wirt setup-admin
```

Run it again to change the password, or if you lost it or your authenticator.

Wirt listens on `10.8.0.1:8080`, which only devices in the tunnel can reach. For the first device,
go through SSH: `ssh -L 8080:10.8.0.1:8080 your-server`, then open http://localhost:8080 and log in
as `admin`.

## Security

- Wirt serves plain HTTP. Keep it inside the tunnel, or put it behind a reverse proxy with HTTPS and
  set `WIRT_COOKIE_SECURE=true`. Don't open its port to the internet.
- Anyone who can log in can read every device's private key.
- Back up `/opt/wirt/data` and `WIRT_SECRET_KEY`, but not in the same place.

## Settings

| Variable | Default | |
|---|---|---|
| `WIRT_SECRET_KEY` | required | 32 bytes, base64; encrypts the devices' private keys |
| `WIRT_LISTEN` | `10.8.0.1:8080` | address to listen on |
| `WIRT_INTERFACE` | from `profiles.json` | WireGuard interface |
| `WIRT_PROFILES` | `/etc/wirt/profiles.json` | profiles file |
| `WIRT_DATA` | `/data` | database and `peers.conf` |
| `WIRT_COOKIE_SECURE` | `false` | `true` behind HTTPS |
| `WIRT_API_TOKEN` | none | bearer token for the read-only API under `/api/v1/` |

To check a changed `profiles.json` against the stored devices before a restart:

```bash
docker compose run --rm wirt check-profiles
```

## Development

```bash
scripts/dev.sh        # http://127.0.0.1:8080, no WireGuard needed; sets up a login first
go test ./...
```

A tag like `v0.1.0` publishes the image. To publish to another registry:

```bash
WIRT_IMAGE=registry.example.org/wirt scripts/release.sh 0.1.0
```

## License

Copyright (C) 2026 Christian Dirnhofer, [AGPL-3.0](LICENSE)
