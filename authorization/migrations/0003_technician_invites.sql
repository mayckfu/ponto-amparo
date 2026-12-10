ALTER TABLE support_accounts
ADD COLUMN role TEXT NOT NULL DEFAULT 'technician'
    CHECK (role IN ('administrator', 'technician'));

-- Store only a digest of the invitation code and require a matching CPF at redemption.
CREATE TABLE technician_invites (
    token_hash BLOB PRIMARY KEY NOT NULL CHECK (length(token_hash) = 32),
    cpf_lookup BLOB NOT NULL CHECK (length(cpf_lookup) = 32),
    invited_by TEXT NOT NULL REFERENCES support_accounts(account_subject),
    expires_at INTEGER NOT NULL,
    redeemed_at INTEGER,
    revoked_at INTEGER
) STRICT;

CREATE INDEX technician_invites_expiry ON technician_invites (expires_at);
