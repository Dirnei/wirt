# Spec Delta

## Purpose

Decides who can use Wirt's web UI and its JSON API and how they prove it, so that only the
owner manages devices and other programs can read their state.

## ADDED Requirements

### Requirement: Login for admins
Every page except the login page and the health check SHALL require a logged-in admin. An admin
logs in with a name and a password.

#### Scenario: Not logged in
- **WHEN** a browser without a session opens the device list
- **THEN** it is sent to the login page

#### Scenario: Wrong password
- **WHEN** someone logs in with a wrong password
- **THEN** Wirt refuses with a message that does not say whether the name exists

### Requirement: First admin from the environment
When no admin exists, Wirt SHALL create one at start with the name and password from its
environment, and SHALL NOT start without them in that case.

#### Scenario: First start
- **WHEN** Wirt starts on an empty database with the admin password set
- **THEN** that admin can log in

#### Scenario: Later starts
- **WHEN** Wirt starts again with a different password in its environment
- **THEN** the stored password stays unchanged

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
