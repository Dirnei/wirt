# access Specification

## Purpose

Decides who can use Wirt's web UI and its JSON API and how they prove it, so that only the
owner manages devices and other programs can read their state.

## Requirements

### Requirement: Login for admins
Every page except the login page and the health check SHALL require a logged-in admin. An admin
logs in with a name, a password and a current code from an authenticator.

#### Scenario: Not logged in
- **WHEN** a browser without a session opens the device list
- **THEN** it is sent to the login page

#### Scenario: Wrong password
- **WHEN** someone logs in with a wrong name, password or code
- **THEN** Wirt refuses with a message that does not say which of them was wrong

### Requirement: Passwords and sessions
Passwords SHALL be stored only as bcrypt hashes. A session SHALL be a random token in a cookie
that scripts cannot read and that is not sent on requests from other sites; it SHALL expire
and end on logout.

#### Scenario: Logout
- **WHEN** an admin logs out and the old cookie is sent again
- **THEN** Wirt treats the request as not logged in

#### Scenario: Request from another site
- **WHEN** a page on another site makes the browser post to Wirt's remove-device action
- **THEN** Wirt rejects the request and nothing changes

### Requirement: Slow down password guessing
Wirt SHALL delay or refuse logins from a client after several failed attempts in a row.

#### Scenario: Repeated failures
- **WHEN** a client fails to log in five times within a minute
- **THEN** its further attempts are refused for a while, also with the right password

### Requirement: Read-only JSON API with a token
Wirt SHALL answer `GET` requests under `/api/v1/` for users, devices with their status, and
profiles, as JSON, only with the API token from its environment as a bearer token. The API
SHALL NOT change anything and SHALL NOT return private keys or configs.

#### Scenario: Devices for a dashboard
- **WHEN** a client calls `GET /api/v1/devices` with the right token
- **THEN** it gets each device's name, user, profile, address, latest handshake and byte counts

#### Scenario: No token
- **WHEN** a client calls `GET /api/v1/devices` without a token or with a wrong one
- **THEN** it gets 401

#### Scenario: No API token configured
- **WHEN** Wirt runs without an API token in its environment
- **THEN** every API request gets 401

### Requirement: Health check
Wirt SHALL answer `GET /healthz` without login with 200 when it can reach its database and
the interface, and 503 otherwise.

#### Scenario: Interface gone
- **WHEN** the WireGuard interface does not exist
- **THEN** `/healthz` answers 503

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
