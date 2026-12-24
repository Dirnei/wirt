CREATE TABLE admins (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

-- token_hash is the SHA-256 of the cookie value; the cookie value itself is never stored.
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE users (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

-- No rows for a user means the user may have devices in any profile.
CREATE TABLE user_profiles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    profile TEXT NOT NULL,
    PRIMARY KEY (user_id, profile)
);

-- state: 'active', or 'removing' while the peer is being taken off the interface.
CREATE TABLE devices (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users(id),
    name           TEXT NOT NULL,
    profile        TEXT NOT NULL,
    address        TEXT NOT NULL UNIQUE,
    public_key     TEXT NOT NULL UNIQUE,
    private_key    BLOB NOT NULL,
    state          TEXT NOT NULL DEFAULT 'active',
    config_changed INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    UNIQUE (user_id, name)
);
