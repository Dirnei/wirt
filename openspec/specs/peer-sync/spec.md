# peer-sync Specification

## Purpose

Keeps the WireGuard server's peers in step with Wirt's devices while it runs and across
restarts of the interface, without ever changing a peer that Wirt did not create.

## Requirements

### Requirement: Changes take effect at once
Adding a device, renewing its keys, moving it to another profile and removing it SHALL change
the server's peers immediately, without restarting the interface.

#### Scenario: Device added
- **WHEN** an admin adds a device
- **THEN** `wg show` on the server lists its public key with its address as allowed IP before the page answers, and other peers keep their handshakes

#### Scenario: Device removed
- **WHEN** an admin removes a device
- **THEN** its peer is gone from the server and the device can no longer connect

### Requirement: Only Wirt's own peers are touched
Wirt SHALL add, change and remove only peers whose public key belongs to one of its devices. It
SHALL NOT replace the server's peer list, and SHALL NOT remove or change any other peer, also
not at start.

#### Scenario: Ansible peers present
- **GIVEN** the server has the peers `gateway` and `desktop`, configured by Ansible
- **WHEN** Wirt starts, adds a device and removes another
- **THEN** `gateway` and `desktop` are still configured unchanged and never lost their handshake

#### Scenario: Unknown peer in a profile range
- **GIVEN** a peer that is not one of Wirt's devices
- **WHEN** Wirt starts and reconciles
- **THEN** it leaves that peer alone and logs a warning with its public key

#### Scenario: Tested without a server
- **WHEN** the test suite runs against a fake WireGuard device that records every change request
- **THEN** no request replaces the peer list, and every removal names a key of a removed Wirt device

### Requirement: Peers restored at start
At start Wirt SHALL make sure every stored device has its peer on the server with the right
address, and finish any removal that was interrupted.

#### Scenario: Peer missing after a restart
- **GIVEN** the interface was recreated without Wirt's peers
- **WHEN** Wirt starts
- **THEN** every device's peer is present again

#### Scenario: Interrupted removal
- **GIVEN** Wirt stopped after marking a device removed but before removing its peer
- **WHEN** Wirt starts
- **THEN** the peer is removed and the device is gone

### Requirement: Peer file for the server
After every change Wirt SHALL write all its peers, and only those, to its peer file in WireGuard
configuration format, so that `wg addconf` of that file restores them. The file SHALL be
replaced atomically and readable only by its owner.

#### Scenario: Restart of the interface
- **GIVEN** three Wirt devices
- **WHEN** the interface is restarted and loads the peer file with `wg addconf`
- **THEN** exactly those three peers are back, with their addresses

#### Scenario: Crash while writing
- **WHEN** Wirt is killed while it writes the file
- **THEN** the file holds either the previous or the new complete set of peers

### Requirement: Failure leaves things consistent
When the server rejects a change, Wirt SHALL NOT store it, and SHALL show the error.

#### Scenario: Interface missing
- **WHEN** an admin adds a device while the interface does not exist
- **THEN** Wirt shows an error, and neither the database nor the peer file has the device
