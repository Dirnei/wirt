# Set up the admin in the terminal, log in with password and code

## Why

The first admin's password comes from `WIRT_ADMIN_PASSWORD`, so it lies in plain text in a file on
the server and shows in `docker inspect`. It can never be changed or recovered, and it is the only
thing between the tunnel and every device's private key. The first public version should not start
that way.

## What Changes

- New command `wirt setup-admin`, run on the server. It asks for a password or generates one, shows
  a TOTP secret as a QR code in the terminal, and saves both only after a correct code was entered.
- Running it again replaces the admin and ends all sessions. This is how a password is changed and
  how a lost password or authenticator is recovered.
- **BREAKING**: logging in needs the name, the password and a current code. Each code works once.
- **BREAKING**: `WIRT_ADMIN_NAME` and `WIRT_ADMIN_PASSWORD` are gone. Wirt starts without an admin;
  until one is set up nobody can log in, and the log and the login page say what to do.
- An admin from before this change is removed by the migration and has to be set up again. No
  version was released, so this affects test installations only.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `access`: how the admin is created and replaced, and what a login needs.

## Impact

- `cmd/wirt`: new command. `internal/auth`: TOTP, login, replacing the admin. `internal/store`:
  migration 002. `internal/devices`: the sealer also seals the TOTP secret. Login page, README,
  `scripts/dev.sh`.
- New dependency: `golang.org/x/term`, to read a password without showing it.
- No change for devices, peers, profiles or the JSON API.
