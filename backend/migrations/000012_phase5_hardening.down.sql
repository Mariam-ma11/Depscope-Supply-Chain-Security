DO $$ BEGIN IF EXISTS (SELECT 1 FROM phase5_zip_inputs) THEN
 RAISE EXCEPTION 'Drain encrypted ZIP uploads before rollback';
END IF; END $$;
DROP TABLE phase5_email_outbox;
ALTER TABLE phase5_monitors DROP COLUMN email_enabled;
ALTER TABLE phase5_zip_inputs DROP COLUMN ciphertext,
 ADD COLUMN payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8388608);
