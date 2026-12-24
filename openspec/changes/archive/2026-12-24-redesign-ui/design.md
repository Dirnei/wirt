# Design

## Context

See proposal.md for the motivation and the link to the mockup. The pages are `html/template` files
with htmx (`hx-boost`), one stylesheet and no build step, all embedded in the binary. Constraints:

- The Content-Security-Policy is `default-src 'self'; style-src 'self'; script-src 'self'`. Inline
  `style` attributes and `<style>` blocks are blocked, so the mockup's inline styling cannot be
  copied; it has to become classes.
- Wirt is reached through the tunnel, so nothing may come from another host.
- Profiles come from `profiles.json`: their number and names are not known to the stylesheet.
- `add-wirt` is not archived yet, so there are no main specs to modify. This change adds only the
  new capability `web-ui`.

## Goals / Non-Goals

**Goals:**
- Match the mockup on all eight screens with plain templates and CSS.
- Keep every page working as a plain form without JavaScript, as today.

**Non-Goals:**
- A light theme or a theme switch.
- Search, filters or live updates of the overview.
- Changes to the JSON API, the database or the rules in `internal/devices`.

## Decisions

**Dark only.** The admin is the only one who logs in; one theme means one set of colours to keep
readable. `color-scheme: dark` makes native selects and checkboxes follow. Considered: following
the system setting as today, which doubles the checks for little use.

**Colours as custom properties** in `wirt.css`, values from the mockup:

| Property | Value | Use |
|---|---|---|
| `--bg` | `#282A2E` | page, form fields |
| `--panel` | `#323539` | header, panels, tables |
| `--panel-head` | `#3A3D42` | table head, disabled button |
| `--line` | `#4A4E55` | borders between things |
| `--control` | `#747A85` | borders of secondary buttons and choices |
| `--field` | `#9299A4` | borders of fields |
| `--ink` | `#F2F3F5` | text |
| `--muted` | `#BBC0C8` | secondary text |
| `--primary` | `#B02E50` | main buttons, white text |
| `--link` / `--link-hover` | `#F7A8BB` / `#FFC2D0` | links |
| `--nav-current` | `#5E303D` | current menu entry |
| `--brand` | `#D04A6C` | logo |
| `--ok` / `--ok-dot` | `#7FDCA8` / `#4CC585` | connected |
| `--danger` / `--danger-line` | `#FFA08F` / `#A8665B` | remove, delete, errors |
| `--warn` / `--warn-bg` / `--warn-line` | `#FFD67A` / `#443A22` / `#80682F` | notice; badge on `#5C4618` |

Remove is outlined in orange-red so it does not read as a main button, which is solid oxblood. The
QR code stays black on white, because many cameras fail on inverted codes.

**Profile colours by position.** Each profile gets a class `p0` to `p5` from its position in
`profiles.json`, repeating after six; each class sets a strong colour (devices) and a dim one
(free addresses). The first two are `#7F9BDB`/`#4A5B80` and `#E0708F`/`#74434F`, which gives
`owner` and `home` the mockup's colours with today's file. The name always stands next to the
colour. Considered: a colour field in `profiles.json`, which would change a file format owned by
Ansible for decoration.

**Font.** Schibsted Grotesk (SIL Open Font License) as one variable `woff2` with the Latin subset,
in `internal/web/static/` next to its licence, `font-display: swap`, falling back to `system-ui`.
Considered: system fonts only, which look different on every machine.

**Logo.** A bottle cap with a W, for *Wirt*, the innkeeper. One SVG, used inline in the layout and
as `static/favicon.svg`, in a `48 x 48` view box:

```svg
<path fill="#D04A6C" d="M44.50 24.00Q49.11 28.43 43.26 31.01Q46.08 36.75 39.70 37.18Q40.39 43.53 34.25 41.75Q32.72 47.96 27.56 44.19Q24.00 49.50 20.44 44.19Q15.28 47.96 13.75 41.75Q7.61 43.53 8.30 37.18Q1.92 36.75 4.74 31.01Q-1.11 28.43 3.50 24.00Q-1.11 19.57 4.74 16.99Q1.92 11.25 8.30 10.82Q7.61 4.47 13.75 6.25Q15.28 0.04 20.44 3.81Q24.00 -1.50 27.56 3.81Q32.72 0.04 34.25 6.25Q40.39 4.47 39.70 10.82Q46.08 11.25 43.26 16.99Q49.11 19.57 44.50 24.00z"/>
<path fill="none" stroke="#FFFFFF" stroke-width="4.6" stroke-linecap="round" stroke-linejoin="round" d="M13.2 17l5.4 15.6 5.4-11.4 5.4 11.4 5.4-15.6"/>
```

**Routes.** `GET /devices` is the overview; `/` and a login lead there. `GET /devices/new?user=ID`
is the add page and `POST /devices` with a `user` field creates the device. It replaces
`POST /users/{id}/devices`, because the user is now a field of the form. The literal
`/devices/new` wins over `/devices/{id}` in `net/http`'s routing. The API routes are untouched.

**Changing the user on the add page.** The offered profiles depend on the user's limits. The user
select reloads the form through htmx (`hx-get="/devices/new"` on change, sending the entered
values as query parameters). Without JavaScript the profiles of the first user are shown and the
service refuses a profile that is not allowed, with the reason, on a page then rendered for the
chosen user.

**Next free address and address use** are read-only queries in `internal/devices`. The next free
address uses the existing `allocate` inside a read transaction, so page and assignment cannot
follow different rules; a full profile is recognised by its refusal. It is a preview: the
address is assigned on creation, and another device may have taken it by then. The count of
assignable addresses leaves out what `allocate` skips (server, reserved, first and last of the
network).

**Address map.** An inline SVG built by the template from a list of cells, each with a class for
its kind, 64 per row, so a `/26` is exactly one row. Only for networks of at most 256 addresses.
The SVG has a text alternative with the counts, which the profile panels also show as text.
Presentation goes through classes and SVG attributes, never `style`.

**When the notice goes away.** Today the flag is cleared when the config is handed out, and the
device page counts as that, because it loads the QR code. This stays: Wirt cannot know whether a
code was scanned. Considered: clearing it at the first handshake after the change, which needs a
new column and says nothing about a device that is switched off.

**Status when the interface cannot be read.** Views carry whether the status is known, so the
templates can show "unknown" and leave out the connected count, instead of showing every device
as never connected.

**Confirmation** stays with `hx-confirm`; the text next to the action already says what happens.
Without JavaScript the form posts directly, as today.

## Risks / Trade-offs

- [An inline style slips in and the policy silently drops it] → A test renders every page and fails
  on `style=` and `<style`.
- [Opening a device page clears the notice although nobody scanned the code] → Accepted, see above;
  the page itself still shows the notice on that visit.
- [The status is as old as the page] → Accepted; reloading refreshes it.
- [The font adds to the binary] → One subset file, well below the size of htmx and Go's runtime.
- [Bookmarks on `/users` as start page] → The address keeps working.

## Migration Plan

Ships as a normal new image; nothing is stored differently. Rolling back is starting the previous
image.
