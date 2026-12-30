CREATE TABLE phase5_monitors (
 scan_id uuid PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
 owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 generation uuid NOT NULL DEFAULT gen_random_uuid(),
 enabled boolean NOT NULL DEFAULT true,
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','checking','complete','partial','unavailable','disabled')),
 next_check timestamptz NOT NULL DEFAULT now(),
 last_attempt timestamptz,
 last_success timestamptz,
 checked integer NOT NULL DEFAULT 0 CHECK (checked>=0),
 skipped integer NOT NULL DEFAULT 0 CHECK (skipped>=0),
 matches jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(matches)='array' AND octet_length(matches::text)<=1048576),
 alerts jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(alerts)='array' AND octet_length(alerts::text)<=1048576),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX phase5_monitor_due ON phase5_monitors(next_check) WHERE enabled;
CREATE INDEX phase5_monitor_owner ON phase5_monitors(owner_id,enabled);
