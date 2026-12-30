-- Do not silently destroy previously queued plaintext uploads.
DO $$ BEGIN IF EXISTS (SELECT 1 FROM phase5_zip_inputs) THEN
 RAISE EXCEPTION 'Drain or cancel queued ZIP uploads before encryption migration';
END IF; END $$;
ALTER TABLE phase5_zip_inputs DROP COLUMN payload,
 ADD COLUMN ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 29 AND 8388636);
ALTER TABLE phase5_monitors ADD COLUMN email_enabled boolean NOT NULL DEFAULT false;
CREATE TABLE phase5_email_outbox (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 scan_id uuid NOT NULL REFERENCES phase5_monitors(scan_id) ON DELETE CASCADE,
 generation uuid NOT NULL,
 new_count integer NOT NULL CHECK(new_count>0),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','sending','sent','failed','cancelled')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 next_attempt timestamptz NOT NULL DEFAULT now(),
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(scan_id,generation)
);
CREATE INDEX phase5_email_due ON phase5_email_outbox(next_attempt) WHERE state IN ('pending','sending');
