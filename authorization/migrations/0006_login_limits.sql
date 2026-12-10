CREATE TABLE technician_login_limits (
    bucket_digest BLOB NOT NULL CHECK (length(bucket_digest) = 32),
    window_start INTEGER NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts > 0),
    PRIMARY KEY (bucket_digest, window_start)
) STRICT;
CREATE INDEX technician_login_limits_expiry ON technician_login_limits (window_start);
