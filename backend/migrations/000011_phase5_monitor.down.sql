DO $$ BEGIN IF EXISTS (SELECT 1 FROM phase5_monitors) THEN RAISE EXCEPTION 'monitor history exists; refusing destructive downgrade'; END IF; END $$;
DROP TABLE phase5_monitors;
