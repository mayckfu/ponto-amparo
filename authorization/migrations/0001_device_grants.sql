-- Each approved grant joins a technician identity to one installation key.
CREATE TABLE support_accounts (
    account_subject TEXT PRIMARY KEY NOT NULL,
    allowed_at INTEGER NOT NULL DEFAULT (unixepoch()),
    disabled_at INTEGER
) STRICT;

CREATE TABLE support_devices (
    device_id TEXT PRIMARY KEY NOT NULL,
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    registered_at INTEGER NOT NULL DEFAULT (unixepoch()),
    revoked_at INTEGER
) STRICT;

CREATE TABLE support_grants (
    device_id TEXT NOT NULL REFERENCES support_devices (device_id),
    account_subject TEXT NOT NULL REFERENCES support_accounts (account_subject),
    authorized_at INTEGER NOT NULL DEFAULT (unixepoch()),
    revoked_at INTEGER,
    PRIMARY KEY (device_id, account_subject)
) STRICT;

-- Pending enrollment challenges are scoped to one device key and TI account.
-- A signed local confirmation must consume the challenge and create the grant atomically.
CREATE TABLE enrollment_challenges (
    challenge_hash BLOB PRIMARY KEY NOT NULL CHECK (length(challenge_hash) = 32),
    device_id TEXT NOT NULL,
    device_public_key BLOB NOT NULL CHECK (length(device_public_key) = 32),
    account_subject TEXT NOT NULL REFERENCES support_accounts (account_subject),
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
) STRICT;

CREATE INDEX enrollment_challenges_expiry ON enrollment_challenges (expires_at);
CREATE INDEX support_grants_account ON support_grants (account_subject, device_id)
    WHERE revoked_at IS NULL;
