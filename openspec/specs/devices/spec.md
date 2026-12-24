# devices Specification

## Purpose

Keeps track of the people who use the tunnel and their devices, gives each device an address
in its profile's range, and hands out a ready WireGuard config for it.

## Requirements

### Requirement: Users
An admin SHALL be able to create, rename and delete users. A user's name SHALL be unique. A
user with devices SHALL NOT be deleted until its devices are removed.

#### Scenario: Create a user
- **WHEN** an admin creates the user `alice`
- **THEN** `alice` appears in the user list with no devices

#### Scenario: Delete a user with devices
- **WHEN** an admin deletes a user that still has a device
- **THEN** Wirt refuses and names the devices

### Requirement: Allowed profiles per user
A user MAY be limited to a set of profiles. A user without a limit SHALL be able to have
devices in any profile; a limited user only in the listed ones.

#### Scenario: Limited user
- **GIVEN** `alice` is limited to `home`
- **WHEN** an admin tries to add a device for `alice` in `owner`
- **THEN** Wirt refuses, and the profile choice for `alice` offers only `home`

#### Scenario: Limit added later
- **GIVEN** `alice` has a device in `owner`
- **WHEN** an admin limits `alice` to `home`
- **THEN** Wirt refuses the limit and names the device that would break it

### Requirement: Devices with one profile
A device SHALL belong to one user and exactly one profile, with a name unique within its user.

#### Scenario: Add a device
- **WHEN** an admin adds the device `pixel` for `bob` in `home`
- **THEN** it is listed under `bob` with profile `home` and its address

### Requirement: Addresses from the profile's range
Wirt SHALL give a new device the lowest address in its profile's range that no device holds and
that is not the server address, a reserved address, or the network's first or last address.

#### Scenario: First device in home
- **GIVEN** no device in `home` (`10.8.0.64/26`)
- **WHEN** a device is added in `home`
- **THEN** it gets `10.8.0.64`

#### Scenario: Freed address
- **GIVEN** devices at `10.8.0.64` and `.65`, and `.64` is removed
- **WHEN** a device is added in `home`
- **THEN** it gets `10.8.0.64`

#### Scenario: Range full
- **WHEN** every address of the range is taken
- **THEN** Wirt refuses the device and says the profile is full

### Requirement: Changing a device's profile
Moving a device to another profile SHALL give it a new address in the new range, keep its keys,
and mark its config as changed.

#### Scenario: home to owner
- **WHEN** an admin moves a device from `home` to `owner`
- **THEN** it gets an address in `10.8.0.128/28`, and Wirt says the device needs its new config

### Requirement: Device config and QR code
For each device Wirt SHALL produce a WireGuard config with its private key, address, DNS and
MTU from the profile, and the server's public key, endpoint and the profile's routed networks,
as a file download and as a QR code.

#### Scenario: Download
- **WHEN** an admin downloads the config of `pixel`
- **THEN** the file `pixel.conf` imports into the WireGuard app, and the device connects and reaches what its profile allows

#### Scenario: QR code
- **WHEN** an admin opens the QR code of `pixel` and a phone's WireGuard app scans it
- **THEN** the app creates the same tunnel as the file

### Requirement: Private keys protected at rest
Device private keys SHALL be stored only encrypted with a key Wirt gets from its environment.
Wirt SHALL NOT start without that key, and SHALL NOT log a private key.

#### Scenario: Database copied
- **WHEN** someone reads the database file without Wirt's key
- **THEN** no device private key can be read from it

### Requirement: New keys for a device
An admin SHALL be able to give a device a new key pair. The old key SHALL stop working at once.

#### Scenario: Lost phone
- **WHEN** an admin renews the keys of `pixel`
- **THEN** the old config no longer connects, and the new config does

### Requirement: Device status
Wirt SHALL show, per device, the time of its latest handshake and the bytes sent and received,
as the server reports them.

#### Scenario: Connected phone
- **WHEN** a phone with the device's config is connected
- **THEN** its device shows a handshake within the last few minutes
