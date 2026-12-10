ALTER TABLE enrollment_challenges ADD COLUMN consumption_receipt TEXT;
CREATE UNIQUE INDEX enrollment_consumption_receipt ON enrollment_challenges (consumption_receipt)
    WHERE consumption_receipt IS NOT NULL;
