-- Adds api_token_usage, used for recording each request made with an API token
CREATE TABLE IF NOT EXISTS api_token_usage ON CLUSTER oonidata_cluster
(
    `ts` DateTime('UTC'),
    `user_id` String,
    `token_hash_prefix` String,
    `method` LowCardinality(String),
    `route` LowCardinality(String),
    `status_code` UInt16,
    `cost` UInt32
)
ENGINE = ReplicatedMergeTree('/clickhouse/{cluster}/tables/{database}/api_token_usage/{shard}', '{replica}')
PARTITION BY toYYYYMM(ts)
ORDER BY (user_id, ts)
SETTINGS index_granularity = 8192;
