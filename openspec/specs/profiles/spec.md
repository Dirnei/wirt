# profiles Specification

## Purpose

Wirt offers only the profiles Ansible defines in `profiles.json`, never changes them, and
refuses to run on a file that is broken or no longer fits the devices it stores.

## Requirements

### Requirement: Profiles come from the file
Wirt SHALL read its profiles, the server's interface, address, network, endpoint and reserved
addresses from `profiles.json` at start, and SHALL offer no way to change them.

#### Scenario: Profiles shown
- **GIVEN** a `profiles.json` with `owner` and `home`
- **WHEN** an admin opens the profile list
- **THEN** it shows those two with their range, routed networks, DNS and MTU, and no edit control

### Requirement: No start without a valid file
Wirt SHALL exit with a non-zero status and a message naming the problem when `profiles.json`
is missing, is not valid JSON, has an unknown version, or breaks a rule on ranges.

#### Scenario: Missing file
- **WHEN** Wirt starts and the configured path does not exist
- **THEN** it exits non-zero with a message naming the path, and listens on no port

#### Scenario: Invalid JSON
- **WHEN** the file is cut off in the middle
- **THEN** Wirt exits non-zero with the parse error and its position

#### Scenario: Overlapping ranges
- **WHEN** two profiles' ranges overlap, or a range contains the server address or a reserved address, or lies outside the network
- **THEN** Wirt exits non-zero naming the profiles or addresses involved

#### Scenario: Duplicate name
- **WHEN** two profiles have the same name
- **THEN** Wirt exits non-zero naming it

### Requirement: No start when devices no longer fit
Wirt SHALL exit with a non-zero status at start when a stored device's profile is missing from
the file or its address lies outside its profile's range.

#### Scenario: Profile removed
- **GIVEN** a stored device in profile `owner`
- **WHEN** Wirt starts with a file without `owner`
- **THEN** it exits non-zero naming `owner` and the device

#### Scenario: Range shrunk
- **GIVEN** a stored device at `10.8.0.100` in `home`
- **WHEN** Wirt starts with `home` as `10.8.0.64/27`
- **THEN** it exits non-zero naming the device and its address

### Requirement: The check as a command
`wirt check-profiles` SHALL apply the same file and device checks to a given file and the
stored devices, without starting the server or changing anything, and exit 0 only if all pass.

#### Scenario: Candidate file is fine
- **WHEN** the play runs `wirt check-profiles` with a candidate file that fits every device
- **THEN** it exits 0 and prints nothing but a summary

#### Scenario: Candidate breaks a device
- **WHEN** the candidate removes a profile that still has devices
- **THEN** it exits non-zero, lists the profile and its devices, and the database is unchanged

#### Scenario: No database yet
- **WHEN** it runs on a host where Wirt has never stored anything
- **THEN** it checks only the file and creates no database
