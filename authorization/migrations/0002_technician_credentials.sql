-- Store a keyed digest of the normalized CPF, never the original CPF.
-- Password verifiers include the KDF identifier, parameters, and unique salt.
CREATE TABLE technician_credentials (
    account_subject TEXT PRIMARY KEY NOT NULL REFERENCES support_accounts(account_subject) ON DELETE CASCADE,
    cpf_lookup BLOB NOT NULL UNIQUE CHECK (length(cpf_lookup) = 32),
    password_verifier TEXT NOT NULL CHECK (length(password_verifier) BETWEEN 32 AND 1024),
    password_updated_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
