# Tasks

## 1. Login

- [x] 1.1 Add TOTP to `internal/auth`; verify the RFC 6238 test vectors, the accepted steps and the `otpauth` address
- [x] 1.2 Add migration 002, let the sealer seal the TOTP secret under its own label, and store and replace the admin; verify tests that the secret is not in the database in plain text, that a device key does not open as one, and that replacing ends all sessions
- [x] 1.3 Require the code in `Login` and remove `Bootstrap`; verify tests for a wrong name, password and code with one message, a code used twice also at the same time, an old code, and the throttle

## 2. Command and page

- [x] 2.1 Add `wirt setup-admin`; verify tests for a chosen, a generated and a too short password, and for a wrong code that leaves the old admin working
- [x] 2.2 Start without an admin, with a warning in the log, and add the code field and the "not set up" notice to the login page; verify `httptest` tests for both

## 3. Around it

- [x] 3.1 Update `scripts/dev.sh` and the README; verify a login after a first run of `scripts/dev.sh`
- [x] 3.2 Verify the whole flow in a browser, and `setup-admin` in a real terminal in the container with a read-only root file system next to a running Wirt
