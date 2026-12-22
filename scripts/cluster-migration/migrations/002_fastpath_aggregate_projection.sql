-- Adds the agg_day_cc_asn_test projection to fastpath: per-day counts by probe_cc, probe_asn and
-- test_name, which /api/v1/aggregation reads for whole days instead of every measurement
-- (ooni/backend#1280). Its count expressions must stay identical to the endpoint's.
-- ReplacingMergeTree allows projections only with deduplicate_merge_projection_mode set; "rebuild"
-- recomputes them on merges, so they match the deduplicated rows.
ALTER TABLE fastpath ON CLUSTER oonidata_cluster
    MODIFY SETTING deduplicate_merge_projection_mode = 'rebuild';

ALTER TABLE fastpath ON CLUSTER oonidata_cluster ADD PROJECTION IF NOT EXISTS agg_day_cc_asn_test
(
    SELECT toDate(measurement_start_time), probe_cc, probe_asn, test_name,
        countIf(anomaly = 't' AND confirmed = 'f' AND msm_failure = 'f'),
        countIf(confirmed = 't' AND msm_failure = 'f'),
        countIf(msm_failure = 't'),
        countIf(anomaly = 'f' AND confirmed = 'f' AND msm_failure = 'f'),
        count()
    GROUP BY toDate(measurement_start_time), probe_cc, probe_asn, test_name
);

ALTER TABLE fastpath ON CLUSTER oonidata_cluster MATERIALIZE PROJECTION agg_day_cc_asn_test;
