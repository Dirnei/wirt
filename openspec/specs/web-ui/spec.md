# web-ui Specification

## Purpose

Lets the admin see at a glance which devices are connected or need attention, and manage users
and devices from a computer or a phone, with the consequence of each action stated beforehand.

## Requirements

### Requirement: Device overview as start page
After login, and at the root address, Wirt SHALL show all devices of all users with name, user,
profile, address and connection status, and how many of them are connected.

#### Scenario: After login
- **GIVEN** `bob` has the devices `pixel` and `laptop`, `alice` has `iphone`, and `pixel` and `iphone` are connected
- **WHEN** an admin logs in
- **THEN** the page lists all three devices with their users and says that 2 of 3 are connected

#### Scenario: No devices yet
- **WHEN** an admin opens the overview and no device exists
- **THEN** the page says so and offers to add a device, or a user first when there is no user

### Requirement: Connection status in words
Wherever a device's status is shown, Wirt SHALL say in words whether it is connected, when it was
last seen, or that it never connected, and SHALL NOT rely on colour alone.

#### Scenario: Never connected
- **WHEN** a device has never had a handshake
- **THEN** its status reads as never connected

#### Scenario: Interface unreadable
- **WHEN** the WireGuard interface cannot be read
- **THEN** the pages say so and still list the devices, with their status shown as unknown and not as disconnected

### Requirement: Devices that need their new config stand out
The overview SHALL name every device whose changed config has not been handed out yet and link to
it.

#### Scenario: Moved device
- **GIVEN** `tablet` was moved to another profile
- **WHEN** an admin opens the overview
- **THEN** a notice names `tablet`, says it cannot connect until it gets its new config, and links to its page

#### Scenario: Config handed out
- **GIVEN** the new config of `tablet` was shown as a QR code or downloaded
- **WHEN** an admin opens the overview
- **THEN** the notice no longer names `tablet`

### Requirement: Adding a device
Wirt SHALL offer a page to add a device by user, name and profile, reachable from the overview and
from a user. For each profile it SHALL show the description, the networks it reaches and the next
free address.

#### Scenario: From a user
- **WHEN** an admin chooses to add a device on the page of `bob`
- **THEN** the page opens with `bob` selected

#### Scenario: Limited user
- **GIVEN** `alice` is limited to `home`
- **WHEN** the page is shown for `alice`
- **THEN** it offers only `home`

#### Scenario: Profile full
- **WHEN** every address of a profile is taken
- **THEN** the page shows that profile as full and it cannot be chosen

#### Scenario: Refused
- **WHEN** Wirt refuses the device, for example because the name is taken
- **THEN** the page shows the reason and keeps what was entered

#### Scenario: Added
- **WHEN** the device is added
- **THEN** its page with QR code and download is shown

### Requirement: Consequences stated before the action
On the pages of a device and a user, Wirt SHALL state next to each action what it changes, and
SHALL ask for confirmation before new keys, removing a device and deleting a user.

#### Scenario: New keys
- **WHEN** an admin looks at a device
- **THEN** the page says next to the action that the old config stops working at once

#### Scenario: Removal cancelled
- **WHEN** an admin chooses to remove a device and declines the confirmation
- **THEN** nothing changes

#### Scenario: User with devices
- **GIVEN** `bob` has devices
- **WHEN** an admin opens the page of `bob`
- **THEN** deleting is not available and the page names the devices to remove first

### Requirement: User list with connections
The user list SHALL show for each user the number of devices, how many of them are connected, and
the allowed profiles.

#### Scenario: Two of three
- **GIVEN** `bob` has three devices, two of them connected, and no profile limit
- **WHEN** an admin opens the user list
- **THEN** the row of `bob` shows 3 devices, 2 connected and any profile

### Requirement: Use of the address space
The profiles page SHALL show for each profile how many of its assignable addresses are in use. For
a tunnel network of up to 256 addresses it SHALL also show a map that tells apart devices, free
addresses of each profile, the server and reserved addresses, and addresses in no profile.

#### Scenario: Addresses in use
- **GIVEN** `home` is `10.8.0.64/26` and five devices are in it
- **WHEN** an admin opens the profiles page
- **THEN** `home` shows 5 of 64 in use and the map marks those five addresses

#### Scenario: Large network
- **WHEN** the tunnel network has more than 256 addresses
- **THEN** the page shows the counts and no map

### Requirement: Usable on a phone
Every page SHALL be usable at a width of 390 pixels without scrolling the page sideways; a wide
table may scroll within its own area.

#### Scenario: Device on a phone
- **WHEN** an admin opens a device at 390 pixels width
- **THEN** QR code, download and every action are reachable by scrolling down only

### Requirement: Accessible pages
Text SHALL have a contrast of at least 4.5:1 against its background. Every action SHALL be
reachable by keyboard with a visible focus, and every form field SHALL have a label.

#### Scenario: Keyboard only
- **WHEN** an admin uses only the keyboard to add a device
- **THEN** every field and button can be reached, the focused one is visible, and the device is added

### Requirement: Works without outside resources
Wirt's pages SHALL load everything they need, including the font, from Wirt itself.

#### Scenario: No internet
- **WHEN** a browser that reaches only the tunnel opens any page
- **THEN** the page appears complete, in its own font, and makes no request to another host
