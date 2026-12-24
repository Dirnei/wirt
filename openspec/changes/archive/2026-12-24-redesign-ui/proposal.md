# Proposal

## Why

Wirt's pages work but look unfinished, and they start from a list of users, so the most common
question, "is it connected?", means opening each user in turn. Actions with very different
consequences (rename, new keys, remove) sit side by side with nothing to tell them apart.

## What Changes

- A new look on every page: slate grey dark theme, oxblood accent, a bottle cap logo, one
  embedded typeface. The light theme is dropped.
- A new start page listing all devices of all users with their status, and a notice for devices
  that need their new config. `/` and the login lead there instead of to the users.
- Adding a device moves to its own page, where a profile is chosen by what it reaches and shows
  the next free address. The one-line form on the user page is replaced by a link to it.
- The device page puts QR code and download first and gives each action its own row that states
  its consequence.
- The user list shows how many devices are connected; deleting a user is not offered while the
  user has devices.
- The profiles page shows how many addresses are in use and a map of the tunnel's addresses.
- All pages are usable on a phone.

## Capabilities

### New Capabilities

- `web-ui`: what the admin sees and can do on Wirt's pages: the device overview, adding and
  managing devices, the user list, the profile and address overview, and use on a phone.

### Modified Capabilities

None. The rules in `access`, `devices`, `profiles` and `peer-sync` (still in the change
`add-wirt`) stay as they are; this change only alters how they are presented.

## Impact

- `internal/web`: all templates, `wirt.css`, new handlers and routes for the device overview and
  the add page, new static files (font with its licence, logo).
- `internal/devices`: read-only queries for the next free address and the use of the address space.
- No change to the database, the JSON API, `profiles.json`, the peer file or the deployment.
- No new Go dependency and no new build step.
