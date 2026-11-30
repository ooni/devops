-- Make fingerprints_dns and fingerprints_http replicated tables.
-- Also drops fingerprints_dns_tmp and fingerprints_http_tmp, the old updater's staging tables.

-- data3 has no fingerprint tables, and EXCHANGE needs one on every node
CREATE TABLE IF NOT EXISTS fingerprints_dns ON CLUSTER oonidata_cluster
(
    `name` String,
    `scope` Enum8('nat' = 1, 'isp' = 2, 'prod' = 3, 'inst' = 4, 'vbw' = 5, 'fp' = 6),
    `other_names` String,
    `location_found` String,
    `pattern_type` Enum8('full' = 1, 'prefix' = 2, 'contains' = 3, 'regexp' = 4),
    `pattern` String,
    `confidence_no_fp` UInt8,
    `expected_countries` String,
    `source` String,
    `exp_url` String,
    `notes` String
)
ENGINE = EmbeddedRocksDB
PRIMARY KEY name;

CREATE TABLE IF NOT EXISTS fingerprints_http ON CLUSTER oonidata_cluster
(
    `name` String,
    `scope` Enum8('nat' = 1, 'isp' = 2, 'prod' = 3, 'inst' = 4, 'vbw' = 5, 'fp' = 6, 'injb' = 7, 'prov' = 8),
    `other_names` String,
    `location_found` String,
    `pattern_type` Enum8('full' = 1, 'prefix' = 2, 'contains' = 3, 'regexp' = 4),
    `pattern` String,
    `confidence_no_fp` UInt8,
    `expected_countries` String,
    `source` String,
    `exp_url` String,
    `notes` String
)
ENGINE = EmbeddedRocksDB
PRIMARY KEY name;

-- The replicated tables, under a temporary name. The Keeper path has the final name, so it stays
-- right after the swap; it is the one ooni/data's updater creates on a new cluster.
CREATE TABLE fingerprints_dns_replicated ON CLUSTER oonidata_cluster
(
    `name` String,
    `scope` Enum8('nat' = 1, 'isp' = 2, 'prod' = 3, 'inst' = 4, 'vbw' = 5, 'fp' = 6),
    `other_names` String,
    `location_found` String,
    `pattern_type` Enum8('full' = 1, 'prefix' = 2, 'contains' = 3, 'regexp' = 4),
    `pattern` String,
    `confidence_no_fp` UInt8,
    `expected_countries` String,
    `source` String,
    `exp_url` String,
    `notes` String
)
ENGINE = ReplicatedReplacingMergeTree('/clickhouse/{cluster}/tables/{database}/fingerprints_dns', '{replica}')
ORDER BY name
SETTINGS index_granularity = 8192;

CREATE TABLE fingerprints_http_replicated ON CLUSTER oonidata_cluster
(
    `name` String,
    `scope` Enum8('nat' = 1, 'isp' = 2, 'prod' = 3, 'inst' = 4, 'vbw' = 5, 'fp' = 6, 'injb' = 7, 'prov' = 8),
    `other_names` String,
    `location_found` String,
    `pattern_type` Enum8('full' = 1, 'prefix' = 2, 'contains' = 3, 'regexp' = 4),
    `pattern` String,
    `confidence_no_fp` UInt8,
    `expected_countries` String,
    `source` String,
    `exp_url` String,
    `notes` String
)
ENGINE = ReplicatedReplacingMergeTree('/clickhouse/{cluster}/tables/{database}/fingerprints_http', '{replica}')
ORDER BY name
SETTINGS index_granularity = 8192;

-- This node's rows (data1's in production), as the updater loads them: a temporary table, then
-- REPLACE PARTITION, which alter_sync = 2 makes wait until every replica has them. It fails if a
-- replica is down, before anything was swapped.
CREATE TEMPORARY TABLE fingerprints_dns_staging AS fingerprints_dns_replicated ENGINE = ReplacingMergeTree ORDER BY name;
CREATE TEMPORARY TABLE fingerprints_http_staging AS fingerprints_http_replicated ENGINE = ReplacingMergeTree ORDER BY name;
INSERT INTO fingerprints_dns_staging SELECT * FROM fingerprints_dns;
INSERT INTO fingerprints_http_staging SELECT * FROM fingerprints_http;
ALTER TABLE fingerprints_dns_replicated REPLACE PARTITION tuple() FROM fingerprints_dns_staging SETTINGS alter_sync = 2;
ALTER TABLE fingerprints_http_replicated REPLACE PARTITION tuple() FROM fingerprints_http_staging SETTINGS alter_sync = 2;

-- Atomic on each node: readers see the old table or the new one
EXCHANGE TABLES fingerprints_dns_replicated AND fingerprints_dns ON CLUSTER oonidata_cluster;
EXCHANGE TABLES fingerprints_http_replicated AND fingerprints_http ON CLUSTER oonidata_cluster;

-- The old RocksDB tables, now under the temporary names, and the old updater's staging tables
DROP TABLE fingerprints_dns_replicated ON CLUSTER oonidata_cluster SYNC;
DROP TABLE fingerprints_http_replicated ON CLUSTER oonidata_cluster SYNC;
DROP TABLE IF EXISTS fingerprints_dns_tmp ON CLUSTER oonidata_cluster SYNC;
DROP TABLE IF EXISTS fingerprints_http_tmp ON CLUSTER oonidata_cluster SYNC;
