-- An admin now needs an authenticator. Admins without one cannot log in, so they are removed and
-- set up again with `wirt setup-admin`. Their sessions go with them.
DELETE FROM sessions;
DELETE FROM admins;

-- totp_secret is sealed. totp_last_step is the time step of the last accepted code.
ALTER TABLE admins ADD COLUMN totp_secret BLOB NOT NULL DEFAULT x'';
ALTER TABLE admins ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
