CREATE TABLE threat_intel_snapshots (
 source text NOT NULL CHECK (source IN ('kev','epss','mal')),
 version text NOT NULL, version_date date NOT NULL,
 synced_at timestamptz NOT NULL, record_count integer NOT NULL CHECK(record_count>=0),
 PRIMARY KEY(source,version)
);
INSERT INTO threat_intel_snapshots(source,version,version_date,synced_at,record_count)
SELECT source,version,data_date,synced_at,(SELECT count(*) FROM jsonb_object_keys(payload))
FROM threat_intel_metadata WHERE jsonb_typeof(payload)='object';
CREATE TABLE benchmark_runs (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 recorded_at timestamptz NOT NULL DEFAULT now(),
 dataset_sha256 text NOT NULL CHECK(dataset_sha256 ~ '^[a-f0-9]{64}$'),
 payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object')
);
