# Design

## Context

`auth.Bootstrap` creates the admin at start from the environment. The database holds a bcrypt hash;
device keys are sealed with AES-256-GCM under `WIRT_SECRET_KEY`. Wirt usually runs on plain HTTP
inside the tunnel, in a container without a shell and with a read-only root file system.

## Goals / Non-Goals

**Goals:**
- No password or other login secret in a file, in the environment or in a log.
- A second factor that works without HTTPS and with a YubiKey (through Yubico Authenticator).
- A way back in for whoever controls the server.

**Non-Goals:**
- WebAuthn, which browsers allow only with HTTPS and a domain name; planned for 0.2.0.
- Several admins, or changing the login in the web UI.
- Protection from a fake login page that asks for password and code.

## Decisions

**A command on the server, not a setup page.** `docker compose exec wirt /wirt setup-admin` needs
control of the server, and whoever has that controls Wirt anyway. Considered: a one-time link to a
setup page, which adds pages and a secret that opens them. Considered: accepting the first visitor,
which lets anyone in the tunnel win the race.

**One admin, replaced as a whole.** The command deletes the admin rows and inserts the new one in
one transaction; the sessions go with them through the foreign key. `--name` sets the name, `admin`
by default. Nothing changes before the code was right, so an aborted run leaves the old login.

**TOTP as authenticator apps expect it**: RFC 6238 with SHA-1, 6 digits, 30 seconds, a random secret
of 20 bytes. It is about 20 lines on the standard library and checked against the RFC's test
vectors, so no dependency. The step before and after the current one are accepted for clocks that
are slightly off.

**Each code once.** `totp_last_step` holds the step of the last accepted code; a login must move it
forward with a conditional `UPDATE`, so two logins at the same time cannot both use a code. The code
typed during setup counts as used.

**One message for every failed login**, whether the name, the password or the code is wrong. A
code is used up only when the password was right. All failures count for the throttle.

**The secret is sealed** with the existing sealer. The additional data is a fixed label instead of a
device id, so a sealed device key does not open as a TOTP secret or the other way round.

**Terminal.** With a terminal the password is read without echo and asked twice; Enter alone
generates 26 random characters and shows them once. The QR code is printed with half-block
characters, and the secret as text for typing. Without a terminal the command reads the same
answers line by line, which tests use.

**Local development.** `scripts/dev.sh` runs `setup-admin` when there is no database yet. A built-in
development login was considered and left out: it would be a known password in the binary.

## Risks / Trade-offs

- [The secret stays in the terminal's scrollback] → The command says to clear it.
- [The server's clock is wrong] → Setup fails with a message that names the clock, before anything
  is saved.
- [`WIRT_SECRET_KEY` changes] → Logging in fails until `setup-admin` runs again; device configs need
  the old key in any case.

## Migration Plan

Migration 002 adds the columns and deletes existing admins. Then run `setup-admin`.
