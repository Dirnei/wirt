# Spec Delta

## ADDED Requirements

### Requirement: Admin set up on the server
Wirt SHALL have a command that sets the admin's name, password and authenticator secret. It SHALL
save them only after a correct code from the authenticator was entered. Wirt SHALL NOT take a login
secret from its environment, and SHALL NOT have a default one.

#### Scenario: First setup
- **WHEN** the command runs on the server, a password is entered and the shown secret's current code is typed in
- **THEN** that admin can log in with the password and the next code

#### Scenario: Generated password
- **WHEN** no password is entered
- **THEN** the command generates a random one and shows it once

#### Scenario: Wrong code during setup
- **WHEN** the code typed in is wrong
- **THEN** nothing is saved, and an existing admin can still log in as before

#### Scenario: Setting up again
- **WHEN** the command completes although there is an admin
- **THEN** the old password and authenticator no longer work and all sessions have ended

#### Scenario: Not set up yet
- **WHEN** Wirt runs without an admin
- **THEN** nobody can log in, and the login page says that the admin has to be set up on the server

### Requirement: Authenticator codes
A login code SHALL be accepted once, and only around the time it is valid. The authenticator secret
SHALL be stored encrypted.

#### Scenario: Code used twice
- **WHEN** someone logs in with the right password and a code that was already used
- **THEN** Wirt refuses

#### Scenario: Old code
- **WHEN** someone logs in with the right password and a code from two minutes ago
- **THEN** Wirt refuses

## MODIFIED Requirements

### Requirement: Login for admins
Every page except the login page and the health check SHALL require a logged-in admin. An admin
logs in with a name, a password and a current code from an authenticator.

#### Scenario: Not logged in
- **WHEN** a browser without a session opens the device list
- **THEN** it is sent to the login page

#### Scenario: Wrong password
- **WHEN** someone logs in with a wrong name, password or code
- **THEN** Wirt refuses with a message that does not say which of them was wrong

## REMOVED Requirements

### Requirement: First admin from the environment
**Reason**: It kept the password in plain text on the server and gave no way to change it.
**Migration**: Remove `WIRT_ADMIN_NAME` and `WIRT_ADMIN_PASSWORD`, and run `wirt setup-admin`.
