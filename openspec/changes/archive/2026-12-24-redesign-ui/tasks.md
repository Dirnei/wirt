# Tasks

## 1. Look and layout

- [x] 1.1 Add the Schibsted Grotesk variable `woff2` (Latin subset) with its licence and `favicon.svg` with the logo to `internal/web/static/`; verify an `httptest` test gets each with 200 and the right content type
- [x] 1.2 Rewrite `wirt.css` with the colours, type, buttons, fields, panels, tables, badges, status, notices and profile classes `p0` to `p5` from design.md, dark only, with a visible focus; verify a test computes a contrast of at least 4.5:1 for each text and background pair in use
- [x] 1.3 Rebuild `layout.html` (logo, menu with Devices, Users and Profiles, log out, wrapping at phone width) and `login.html`; verify a test that renders every page and fails on `style=`, `<style` or a URL to another host, and that the login page matches the mockup in a browser

## 2. Device overview

- [x] 2.1 Extend the device views with whether the status is known and a status text (connected, last seen, never connected, unknown); verify unit tests for all four, including a fake interface that fails
- [x] 2.2 Add `GET /devices` with all devices, the connected count, the notice for devices that need their new config and the empty states, and lead `/` and the login there; verify `httptest` tests for the scenarios of "Device overview as start page", "Connection status in words" and "Devices that need their new config stand out"

## 3. Adding a device

- [x] 3.1 Add the next free address per profile to `internal/devices`, sharing `allocate`; verify unit tests that it equals the address the next added device gets, skips reserved addresses, reports a full profile and changes nothing
- [x] 3.2 Add `GET /devices/new` and `POST /devices`, reload the profiles when the user changes, and remove `POST /users/{id}/devices`; verify `httptest` tests for every scenario of "Adding a device", and one that posts without `HX-Request`

## 4. Device and user pages

- [x] 4.1 Rebuild `device.html` with QR code and download first, details, and one row per action with its consequence; verify `httptest` tests that each consequence and confirmation is present, and that the existing rename, move, renew and remove tests still pass
- [x] 4.2 Rebuild `users.html` with the connected count and `user.html` with devices, allowed profiles and actions, deleting disabled while there are devices; verify `httptest` tests for "User list with connections" and "User with devices", and that a direct delete request is still refused

## 5. Profiles and address map

- [x] 5.1 Add the use of the address space to `internal/devices` (assignable and used per profile, kind of each address); verify unit tests with the sample profiles, a full profile and a network larger than 256 addresses
- [x] 5.2 Rebuild `profiles.html` with counts, details, map and legend; verify `httptest` tests for both scenarios of "Use of the address space" and that the page still has no edit control

## 6. Integration check

- [x] 6.1 Run `scripts/dev.sh` and go through the whole flow in a browser at 1280 and 390 pixels (log in, add user, add device, QR code, download, move, new keys, remove, delete user), once with the keyboard only and once with JavaScript off; verify against the mockup, with no Content-Security-Policy errors in the console, no sideways scrolling and no request to another host
- [x] 6.2 Verify `go vet ./...` and `go test ./...` pass and the image still builds and stays under 30 MB

## Workflow follow-up

- Archive `add-wirt` before this change, so that the main specs exist in order.
