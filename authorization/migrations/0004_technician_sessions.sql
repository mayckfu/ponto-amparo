CREATE TABLE technician_sessions (
    session_digest BLOB PRIMARY KEY NOT NULL CHECK (length(session_digest) = 32),
    account_subject TEXT NOT NULL REFERENCES support_accounts(account_subject) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

CREATE INDEX technician_sessions_expiry ON technician_sessions (expires_at);
