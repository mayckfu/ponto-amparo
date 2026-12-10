ALTER TABLE technician_invites ADD COLUMN redeemed_subject TEXT;
CREATE UNIQUE INDEX technician_invites_redeemed_subject
    ON technician_invites (redeemed_subject) WHERE redeemed_subject IS NOT NULL;
