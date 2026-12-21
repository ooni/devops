# Runbooks

Below you will find runbooks for common tasks and operations to manage our infra.

## OONI Data Pipeline

### Deploying updates

There are two main ways to update the OONI Data pipeline codebase.

1. Faster iterative approach
2. More stable ansible based

#### Faster iterative appraoch

This is mostly useful for while you are developing and need a quick turnaround.

1. Login to `clickhouse1.prod.ooni.io`
2. Update the codebase via git using `cd /opt/airflow/oonidata/oonipipeline && sudo -u airflow git pull`
3. Upgrade the pip oonipipeline installation using `sudo -u miniconda /opt/miniconda/bin/pip install --upgrade /opt/airflow/oonidata/oonipipeline/`
4. You can check the version by running `sudo -u airflow CONFIG_FILE=/etc/ooni/pipeline/oonipipeline-config.toml /opt/miniconda/bin/python -m oonipipeline.main --version`

#### Ansible based

TODO

#### Deploying updates

Backfilling event detector tables

You can run a backfill task using the `event-detector` command, like so:
```
sudo -u airflow CONFIG_FILE=/etc/ooni/pipeline/oonipipeline-config.toml /opt/miniconda/bin/python -m oonipipeline.main event-detector --start-at 2024-01-01 --end-at 2025-01-01
```

## Monitoring deployment runbook

The monitoring stack is deployed and configured by
[Ansible](#tool:ansible) on the [monitoring.ooni.org](#monitoring.ooni.org)&thinsp;🖥
host using the following playbook:
<https://github.com/ooni/sysadmin/blob/master/ansible/deploy-monitoring-config.yml>

It includes:

- [Grafana](#grafana)&thinsp;🔧 at <https://grafana.ooni.org>

- [Jupyter Notebook](#jupyter-notebook)&thinsp;🔧 at <https://jupyter.ooni.org>

- [Vector](#tool:vector) (see [Log management](#log-management)&thinsp;💡)

- local [Netdata](#tool:netdata), [Blackbox exporter](#blackbox-exporter)&thinsp;🔧, etc

- [Prometheus](#prometheus)&thinsp;🔧 at <https://prometheus.ooni.org>

It also configures the FQDNs:

- loghost.ooni.org

- monitoring.ooni.org

- netdata.ooni.org

This also includes the credentials to access the Web UIs. They are
deployed as `/etc/nginx/monitoring.htpasswd` from
`ansible/roles/monitoring/files/htpasswd`

**Warning** the following steps are dangerously broken. Applying the changes
will either not work or worse break production.

If you must do something of this sort, you will unfortunately have to resort of
specifying the particular substeps you want to run using the `-t` tag filter
(eg. `-t prometheus-conf` to update the prometheus configuration.

Steps:

1.  Review [Ansible playbooks summary](#ansible-playbooks-summary)&thinsp;📒,
    [Deploying a new host](#run:newhost) [Grafana dashboards](#grafana-dashboards)&thinsp;💡.

2.  Run `./play deploy-monitoring.yml -l monitoring.ooni.org --diff -C`
    and review the output

3.  Run `./play deploy-monitoring.yml -l monitoring.ooni.org --diff` and
    review the output

## Updating Blackbox Exporter runbook

This runbook describes updating [Blackbox exporter](#blackbox-exporter)&thinsp;🔧.

The `blackbox_exporter` role in ansible is pulled in by the `deploy-monitoring.yml`
runbook.

The configuration file is at `roles/blackbox_exporter/templates/blackbox.yml.j2`
together with `host_vars/monitoring.ooni.org/vars.yml`.

To add a simple HTTP[S] check, for example, you can copy the "ooni website" block.

Edit it and run the deployment of the monitoring stack as described in the previous subchapter.

## Deploying a new host

To deploy a new host:

1.  Choose a FQDN like \$name.ooni.org based on the
    [DNS naming policy](#dns-naming-policy)&thinsp;💡

2.  Deploy the physical host or VM using Debian Stable

3.  Create `A` and `AAAA` records for the FQDN in the Namecheap web UI

4.  Follow [Updating DNS diagrams](#updating-dns-diagrams)&thinsp;📒

5.  Review the `inventory` file and git-commit it

6.  Deploy the required stack. Run ansible it test mode first. For
    example this would deploy a backend host:

        ./play deploy-backend.yml --diff -l <name>.ooni.org -C
        ./play deploy-backend.yml --diff -l <name>.ooni.org

7.  Update [Prometheus](#prometheus)&thinsp;🔧 by following
    [Monitoring deployment runbook](#monitoring-deployment-runbook)&thinsp;📒

8.  git-push the commits

Also see [Monitoring deployment runbook](#monitoring-deployment-runbook)&thinsp;📒 for an
example of deployment.

## Deleting a host

1. Remove it from `inventory`

2. Update the monitoring deployment using:

```
./play deploy-monitoring.yml -t prometheus-conf -l monitoring.ooni.org --diff
```

## Weekly measurements review runbook

On a daily or weekly basis the following dashboards and Jupyter notebooks can be reviewed to detect unexpected patterns in measurements focusing on measurement drops, slowdowns or any potential issue affecting the backend infrastructure.

When browsing the dashboards expand the time range to one year in order to spot long term trends.
Also zoom in to the last month to spot small glitches that could otherwise go unnoticed.

Review the [API and fastpath](#api-and-fastpath)&thinsp;📊 dashboard for the production backend host[s] for measurement flow, CPU and memory load,
timings of various API calls, disk usage.

Review the [Incoming measurements notebook](#incoming-measurements-notebook)&thinsp;📔 for unexpected trends.

Quickly review the following dashboards for unexpected changes:

 * [Long term measurements prediction notebook](#long-term-measurements-prediction-notebook)&thinsp;📔
 * [Test helpers dashboard](#test-helpers-dashboard)&thinsp;📊
 * [Test helper failure rate notebook](#test-helper-failure-rate-notebook)&thinsp;📔
 * [Database backup dashboard](#database-backup-dashboard)&thinsp;📊
 * [GeoIP MMDB database dashboard](#geoip-mmdb-database-dashboard)&thinsp;📊
 * [GeoIP dashboard](#geoip-mmdb-database-dashboard)&thinsp;📊
 * [Fingerprint updater dashboard](#fingerprint-updater-dashboard)&thinsp;📊
 * [ASN metadata updater dashboard](#asn-metadata-updater-dashboard)&thinsp;📊

Also check <https://jupyter.ooni.org/view/notebooks/jupycron/summary.html> for glitches like notebooks not being run etc.


## Grafana backup runbook
This runbook describes how to back up dashboards and alarms in Grafana.
It does not include backing up datapoints stored in
[Prometheus](#prometheus)&thinsp;🔧.

The Grafana SQLite database can be dumped by running:

```bash
sqlite3 -line /var/lib/grafana/grafana.db '.dump' > grafana_dump.sql
```

Future implementation is tracked in:
[Implement Grafana dashboard and alarms backup](#implement-grafana-dashboard-and-alarms-backup)&thinsp;🐞


## ClickHouse backup runbook
The `ooni` database on the ClickHouse cluster is backed up to Cloudflare R2
by the `clickhouse_backup` Ansible role, using ClickHouse's native `BACKUP`.
Each host runs the jobs set in its host_vars, one after the other:

| Host | Job | Bucket | Tables |
|---|---|---|---|
| data3 | `measurements` | `ooni-clickhouse-backup` | every replicated table, minus data1's |
| data1 | `data1` | `ooni-clickhouse-backup` | `clickhouse_backup_data1_tables`: plain MergeTree tables whose data only data1 holds |

data3 runs the backup for the replicated tables because it isn't on a critical
path like data1 (fastpath, airflow) or data2 (oonimeasurements).
Both jobs write to the one bucket: no table needs a bucket of its own.
When a data1-only table becomes replicated, remove it from
`clickhouse_backup_data1_tables` and data3 picks it up.

- `ooni-clickhouse-backup.timer` runs `/usr/local/bin/ooni-clickhouse-backup run`
  weekly, on Sundays at 02:30 UTC (`clickhouse_backup_on_calendar`).
- Each table has its own chain: a full backup, then weekly incrementals, each
  on top of the one before. A table starts a new chain with its first backup
  of each calendar month (UTC): the first Sunday of the month.
  Once a new chain is complete, older chains are deleted unless pinned.
- EmbeddedRocksDB and Join tables (`test_groups`): `BACKUP` saves only their
  schema, so their rows are also exported to `data.native.zst` inside each
  backup.
- Not backed up: `fingerprints_dns` and `fingerprints_http`, which are only on
  data1 and data2 and which the hourly updater rebuilds, and `session_expunge`,
  which is empty and no longer used. They're in
  `clickhouse_backup_exclude_tables`, with the other tables that are never
  backed up.
- After each run, data3 lists the tables on every node of the cluster
  (`clickhouse_backup_check_cluster`) and reports any that no job backs up and
  that aren't excluded, e.g. a new table created on data1 only.
- R2 rejects multipart uploads whose parts (all but the last) differ in
  size, so `clickhouse_backup_s3_settings` fixes ClickHouse's part size at
  128 MiB (`s3_upload_part_size_multiply_factor: 1`). R2 allows 10,000 parts,
  so one backup file can reach 1.25 TiB.
- Two complete chains are kept per table (`clickhouse_backup_keep_chains`),
  so a month or two of restore points.
- Bandwidth is capped with `clickhouse_backup_max_bandwidth`, at 100 MB/s.
- One part uploads at a time per file (`s3_max_inflight_parts_for_one_file: 1`
  in `clickhouse_backup_s3_settings`). With ClickHouse's default of 20, the
  parts in flight shared the cap so thinly that their uploads timed out.

Layout in the bucket:

```
prod/ooni/<table>/<chain>/<backup>/          native backup (first one is full)
prod/ooni/<table>/<chain>/KEEP-<label>       pinned chain, never pruned
```

The backup script passes the bucket keys in its `BACKUP` and `s3()` queries;
ClickHouse's config has none, so other ClickHouse users can't reach the bucket.
`query_log` hides them. Before 25.8, each incremental's `.backup` file records
them in plain text: don't publish the bucket, and rotate the keys after the
upgrade to 25.8. A node that had the old `config.d/ooni_backup_s3.xml` and has
run no S3 query since it started keeps those keys until it restarts.

ClickHouse cancels running backups when it stops
(`shutdown_wait_backups_and_restores` off, in `config.d/ooni_backup_shutdown.xml`),
so a restart during a full backup, e.g. for a security update, doesn't wait
for the rest of the backup. It still waits for the files being uploaded, up
to `backup_threads` (16) at once, to finish: ClickHouse can't interrupt a
file's upload (24.8 and 25.8). At the bandwidth cap that can take minutes for
the largest files; to see how large they are:

```sql
SELECT table, formatReadableSize(max(column_data_compressed_bytes)) AS largest
FROM system.parts_columns WHERE database = 'ooni' AND active
GROUP BY table ORDER BY max(column_data_compressed_bytes) DESC LIMIT 5
```

Neither `KILL QUERY` on the backup nor anything else interrupts those uploads
either.

Rebooting during a backup, e.g. for a security update: check
`ooni_clickhouse_backup_running` or `system.backups`. If a backup is
running, either reboot and let the stop wait for the files in flight, or,
if that can't wait, kill ClickHouse. Nothing kills it automatically, on
purpose: clickhouse-server.service keeps `TimeoutStopSec=infinity`, so the
choice is the operator's. If a `systemctl stop` or the reboot is already
waiting for ClickHouse, killing it lets that finish, and the unit isn't
restarted:

```bash
sudo systemctl kill --signal=KILL clickhouse-server
```

MergeTree data survives this (parts are written atomically, and what's
written is in the page cache), but inserts in progress fail, and ClickHouse
takes longer to start. The backup recovers as from a restart: the run starts
the table again; after a reboot, start a run as above.

ClickHouse reads `shutdown_wait_backups_and_restores` at startup only: after
the role first installs it, restart ClickHouse once while no backup is
running.

BACKUP can't resume a cancelled backup, so that table starts over:
- ClickHouse restarted during a run: once it's back, the run starts the
  cancelled table again (`ClickHouse restarted during the backup ... starting
  it again` in the journal) and goes on with the others.
- The host rebooted during a run: the run isn't finished. The next Sunday's
  run backs up the tables it hadn't and removes what it left; nothing it had
  backed up is lost. To finish sooner, start one: tables already backed up
  this month get a small incremental.
  ```bash
  sudo systemctl start --no-block ooni-clickhouse-backup.service
  ```
  A run with `--full` or `--keep` (upgrades) has to be started again by hand
  with the same options.

The script connects to ClickHouse as the `backup` user, which can take
backups but not restore them or change tables (grants in
`group_vars/clickhouse/vars.yml`). Restore as admin.

### Setting up
1. In the Cloudflare dashboard, create the R2 bucket `ooni-clickhouse-backup`
   (location hint: Western Europe), and an R2 API token with Object Read &
   Write on it.
2. Store the S3 endpoint (`https://<account id>.r2.cloudflarestorage.com`) and
   the token's keys in SSM as
   `/oonidevops/secrets/clickhouse_backup_r2_endpoint`,
   `/oonidevops/secrets/clickhouse_backup_r2_access_key_id` and
   `/oonidevops/secrets/clickhouse_backup_r2_secret_access_key`, and a new
   password for the `backup` ClickHouse user as
   `/oonidevops/secrets/clickhouse_backup_password`.
3. Create the `backup` user on every node of the cluster: data3's check of the
   cluster's tables runs as that user on data1 and data2 too.
   ```bash
   ./play -i inventory deploy-clickhouse.yml -l data1.htz-fsn.prod.ooni.nu,data2.htz-fsn.prod.ooni.nu,data3.htz-fsn.prod.ooni.nu -t clickhouse --diff
   ```
4. Deploy node_exporter, for its textfile directory, then the backups:
   ```bash
   ./play -i inventory deploy-clickhouse.yml -l data1.htz-fsn.prod.ooni.nu,data3.htz-fsn.prod.ooni.nu -t node_exporter --diff
   ./play -i inventory deploy-clickhouse.yml -l data1.htz-fsn.prod.ooni.nu,data3.htz-fsn.prod.ooni.nu -t clickhouse_backup --diff
   ```
   then restart ClickHouse on data1 and data3 while no backup is running, for
   `shutdown_wait_backups_and_restores`, and deploy the alert rules with
   `deploy-monitoring.yml`.
5. The timer takes the first (full) backup at its next run, on Sunday at
   02:30 UTC. To start it on deploy day instead, e.g. a Friday so that it runs
   over the weekend:
   ```bash
   sudo systemctl start --no-block ooni-clickhouse-backup.service
   sudo journalctl -f --identifier ooni-clickhouse-backup
   ```

### Monitoring
After each table, the script writes its result to
`/var/lib/node_exporter/textfile_collector/ooni_clickhouse_backup.prom`
(metrics `ooni_clickhouse_backup_*`, labels `backup` = job and `table`).
Alerts, in `alert_rules.yml`:

- `ClickHouseBackupFailed`: a table's last attempt failed. Nothing is
  deleted, and the next run retries it.
- `ClickHouseTableNotBackedUp`: a table on the cluster is in no backup job and
  not excluded. Add it to a job: replicated tables are backed up by data3's
  `measurements` job, and a table whose data only data1 holds goes in
  `clickhouse_backup_data1_tables`. Or, if it needs no backup, add it to
  `clickhouse_backup_exclude_tables`.
- `ClickHouseBackupClusterCheckFailed`: the run couldn't list the cluster's
  tables, so `ClickHouseTableNotBackedUp` is out of date. The journal has the
  error; ACCESS_DENIED after an upgrade means the `backup` user needs a new
  grant in `group_vars/clickhouse/vars.yml` (25.8 added SHOW COLUMNS ON
  system.tables).
- `ClickHouseBackupCompleted`: a job's run backed up every table. One Slack
  message per run in `#ooni-bots`, no email.
- `ClickHouseBackupStale`: a table hasn't been backed up for 8 days (backups
  are weekly), and no job on its host is in a run started in the last 5 days.
- `ClickHouseBackupMissing`: data1 or data3 hasn't written any results for 8
  days, e.g. since the role was deployed and before its first Sunday run.
- `ClickHouseBackupHostLoadHigh`: data3's 5-minute load is over half its
  CPUs for 15 minutes.
- `ClickHouseBackupDiskFilling`: during a backup, a disk of the host fills
  within a day at the rate of the last 6 hours. A running `BACKUP` keeps the
  parts it copies, so the space merges would free stays used until it ends.
  If the disk would fill first, stop the backup and restart ClickHouse, which
  cancels it, and start a run again later.
- `ClickHouseReplicationLag` and `ClickHouseReplicaReadonly`, for any node of
  the cluster: replication over 15 minutes behind for 30 minutes, or
  read-only replicated tables. A backup on data3 shares its link with
  replication fetches; if one is running, lower
  `clickhouse_backup_max_bandwidth`.

```bash
sudo systemctl status ooni-clickhouse-backup.service
sudo journalctl --identifier ooni-clickhouse-backup --since yesterday
sudo ooni-clickhouse-backup list
```

The unit fails if any table fails; the others are still backed up. If the
script is stopped while ClickHouse keeps running, a `BACKUP` already sent
keeps running inside ClickHouse. The next run refuses to start until it
finishes, or until a ClickHouse restart cancels it:

```sql
SELECT id, status, start_time, error FROM system.backups ORDER BY start_time DESC LIMIT 10
```

### Before upgrading ClickHouse
A server can restore backups taken by the same or an older version, but not
by a newer one. On 24.8, restoring a backup taken on 26.8 crashed the server
(segfault in `restorePartFromBackup`). After an upgrade step that changes the
on-disk format (25.8, 26.3), the only way back is restoring a backup taken
before that step. Each host backs up only its own jobs' tables, so steps 2
and 4 are for both data3 and data1: a host left out has no pinned restore
point, and once its new chains are complete its pre-upgrade ones are pruned.

1. Disable the timers with `clickhouse_backup_enabled: false` (or
   `sudo systemctl stop ooni-clickhouse-backup.timer`) and check that
   `system.backups` shows nothing running.
2. On data3 and on data1, take a pinned backup (incrementals, minutes):
   ```bash
   sudo ooni-clickhouse-backup run --keep pre-25.8.29.51
   ```
3. Upgrade all three nodes. Don't run backups while nodes are on different
   versions.
4. Once the whole upgrade is confirmed good, and with the timer still
   disabled (once enabled, it may start a run straight away for a missed
   Sunday), start new chains on the new version, on data3 and on data1.
   That takes a day or more, so run it as a service rather than in a shell:
   ```bash
   sudo systemd-run --unit=ooni-clickhouse-backup-full -p TimeoutStartSec=infinity \
     -p SyslogIdentifier=ooni-clickhouse-backup /usr/local/bin/ooni-clickhouse-backup run --full
   sudo journalctl -f --identifier ooni-clickhouse-backup
   ```
   When the journal shows `all tables backed up` for every job on both
   hosts, unpin the old chains and re-enable the timers
   (`clickhouse_backup_enabled: true`). `release` unpins the label on every
   table in the bucket, data1's too, so run it on one host only:
   ```bash
   sudo ooni-clickhouse-backup release pre-25.8.29.51
   ```

Data written after a pinned backup isn't in it. If you roll back, that
window has to be filled again by reprocessing those days.

Once on 25.8, narrow the `backup` user's `S3` grant to the bucket. On 24.8,
`S3` allows `s3()` on any URL, and the only limit is the server-wide
`remote_url_allow_hosts`, by host, for every user. 25.8 grants a URL regexp,
and enforces it (checked on 25.8.33.6). In place of `S3`:

```sql
GRANT WRITE ON S3('https://<account id>.r2.cloudflarestorage.com/ooni-clickhouse-backup/.*') TO backup
```

`WRITE` only: the script only writes with `s3()` (the EmbeddedRocksDB and
Join export), and restores run as admin. `BACKUP` doesn't need the grant.
Make the change in `clickhouse_custom_grants` in
`group_vars/clickhouse/vars.yml`: the clickhouse role's grant template only
renders `ON <database>.<table>`, so this grant needs a change to the template
or a task of its own. Then check it as `backup`: `s3()` to another bucket
must fail with `Not enough privileges`, and the backup must still succeed.
Don't go by `SHOW GRANTS`, which shows it as `GRANT S3 ON *.*`. If it isn't
enforced, look at `access_control_improvements` in the server's config
(`enable_read_write_grants`): the test was with the server image's default
config.

### Restoring
Pass the keys from `/etc/ooni/clickhouse-backup.json` in the query, with
`use_same_s3_credentials_for_base_backup` for incrementals:
`RESTORE TABLE ... FROM S3('<url>', '<key id>', '<secret>') SETTINGS
use_same_s3_credentials_for_base_backup = 1`. `ooni-clickhouse-backup list`
prints the latest backup URL of each table. Restoring the latest incremental
restores the whole chain. Run the queries as admin: the `backup` user can't
restore.

1. The database isn't part of a table backup:
   ```sql
   CREATE DATABASE IF NOT EXISTS ooni
   ```
2. Restore tables before the materialized views that read from them, on
   one node, and a view's `TO` table before the view: while a view exists
   without its table, every insert into the view's source fails (fastpath's,
   for `counters_asn_test_list`). A replicated table that still exists makes `RESTORE` fail with
   `REPLICA_ALREADY_EXISTS`: drop it (`DROP TABLE ... SYNC`) or restore on
   another server.
   ```sql
   RESTORE TABLE ooni.obs_web FROM S3('https://<account id>.r2.cloudflarestorage.com/ooni-clickhouse-backup/prod/ooni/obs_web/<chain>/<backup>', '<key id>', '<secret>')
   SETTINGS use_same_s3_credentials_for_base_backup = 1
   ```
3. For EmbeddedRocksDB and Join tables (`test_groups`), load the rows too:
   ```sql
   INSERT INTO ooni.test_groups
   SELECT * FROM s3('<backup URL>/data.native.zst', '<key id>', '<secret>', 'Native')
   ```
4. On the other replicas, create replicated tables with the same
   `SHOW CREATE TABLE` statement; they fetch the data from the restored node.
   Non-replicated tables whose data only data1 holds were backed up from
   data1 (job `data1`); restore them there.
5. Compare row counts and checksums with what you expect, e.g.
   ```sql
   SELECT count(), sum(cityHash64(toString(tuple(*)))) FROM ooni.obs_web
   ```


## Grafana editing
This runbook describes adding new dashboards, panels and alerts in
[Grafana](#grafana)&thinsp;🔧

To add a new dashboard use this
<https://grafana.ooni.org/dashboard/new?orgId=1>

To add a new panel to an existing dashboard load the dashboard and then
click the \"Add\" button on the top.

Many dashboards use variables. For example, on
<https://grafana.ooni.org/d/l-MQSGonk/api-and-fastpath-multihost?orgId=1>
the variables `$host` and `$avgspan` are set on the top left and used in
metrics like:

    avg_over_time(netdata_disk_backlog_milliseconds_average{instance="$host:19999"}[$avgspan])


### Managing Grafana alert rules
Alert rules can be listed at <https://grafana.ooni.org/alerting/list>

> **note**
> The list also shows which alerts are currently alarming, if any.

Click the arrow on the left to expand each alerting rule.

The list shows:

![editing_alerts](../../../assets/images-backend/grafana_alerts_editing.png)

> **note**
> When creating alerts it can be useful to add full URLs linking to
> dashboards, runbooks etc.

To stop notifications create a \"silence\" either:

1.  by further expanding an alert rule (see below) and clicking the
    \"Silence\" button

2.  by inputting it in <https://grafana.ooni.org/alerting/silences>

Screenshot:

![adding_silence](../../../assets/images-backend/grafana_alerts_silence.png)

Additionally, the \"Show state history\" button is useful especially
with flapping alerts.


### Adding new fingerprints
This is performed on <https://github.com/ooni/blocking-fingerprints>

Updates are fetched automatically by
[Fingerprint updater](#fingerprint-updater)&thinsp;⚙

Also see [Fingerprint updater dashboard](#fingerprint-updater-dashboard)&thinsp;📊.


### Backend code changes
This runbook describes making changes to backend components and
deploying them.

Summary of the steps:

1.  Check out the backend repository.

2.  Create a dedicated branch.

3.  Update `debian/changelog` in the component you want to monify. See
    [Package versioning](#package-versioning)&thinsp;💡 for details.

4.  Run unit/functional/integ tests as needed.

5.  Create a pull request.

6.  Ensure the CI workflows are successful.

7.  Deploy the package on the testbed [ams-pg-test.ooni.org](#ams-pg-test.ooni.org)&thinsp;🖥
    and verify the change works as intended.

8.  Add a comment the PR with the deployed version and stage.

9.  Wait for the PR to be approved.

10. Deploy the package to production on
    [backend-fsn.ooni.org](#backend-fsn.ooni.org)&thinsp;🖥. Ensure it is the same version
    that has been used on the testbed. See [API runbook](#api-runbook)&thinsp;📒 for
    deployment steps.

11. Add a comment the PR with the deployed version and stage, then merge
    the PR.

When introducing new metrics:

1.  Create [Grafana](#grafana)&thinsp;🔧 dashboards, alerts and
    [Jupyter Notebook](#jupyter-notebook)&thinsp;🔧 and link them in the PR.

2.  Collect and analize metrics and logs from the testbed stages before
    deploying to production.

3.  Test alarming by simulating incidents.
### Backend component deployment
This runbook provides general steps to deploy backend components on
production hosts.

Review the package changelog and the related pull request.

The amount of testing and monitoring required depends on:

1.  the impact of possible bugs in terms of number of users affected and
    consequences

2.  the level of risk involved in rolling back the change, if needed

3.  the complexity of the change and the risk of unforeseen impact

Monitor the [API and fastpath](#api-and-fastpath)&thinsp;📊 and dedicated . Review past
weeks for any anomaly before starting a deployment.

Ensure that either the database schema is consistent with the new
deployment by creating tables and columns manually, or that the new
codebase is automatically updating the database.

Quickly check past logs.

Follow logs with:

``` bash
sudo journalctl -f --no-hostname
```

While monitoring the logs, deploy the package using the
[The deployer tool](#the-deployer-tool)&thinsp;🔧 tool. (Details on the tool subchapter)


### API runbook
This runbook describes making changes to the [API](#api)&thinsp;⚙ and
deploying it.

Follow [Backend code changes](#backend-code-changes)&thinsp;📒 and
[Backend component deployment](#backend-component-deployment)&thinsp;📒.

In addition, monitor logs from Nginx and API focusing on HTTP errors and
failing SQL queries.

Manually check [Explorer](#explorer)&thinsp;🖱 and other
[Public and private web UIs](#public-and-private-web-uis)&thinsp;💡 as needed.


#### Managing feature flags
To change feature flags in the API a simple pull request like
<https://github.com/ooni/backend/pull/776> is enough.

Follow [Backend code changes](#backend-code-changes)&thinsp;📒 and deploy it after
basic testing on [ams-pg-test.ooni.org](#ams-pg-test.ooni.org)&thinsp;🖥.


### Running database queries
This subsection describes how to run queries against
[ClickHouse](#clickhouse)&thinsp;⚙. You can run queries from
[Jupyter Notebook](#jupyter-notebook)&thinsp;🔧 or from the CLI:

```bash
    ssh <backend_host>
    $ clickhouse-client
```

Prefer using the default user when possible. To log in as admin:

```bash
    $ clickhouse-client -u admin --password <redacted>
```

> **note**
> Heavy queries can impact the production database. When in doubt run them
> on the CLI interface in order to terminate them using CTRL-C if needed.

> **warning**
> ClickHouse is not transactional! Always test queries that mutate schemas
> or data on testbeds like [ams-pg-test.ooni.org](#ams-pg-test.ooni.org)&thinsp;🖥

For long running queries see the use of timeouts in
[Fastpath deduplication](#fastpath-deduplication)&thinsp;📒

Also see [Dropping tables](#dropping-tables)&thinsp;📒,
[Investigating table sizes](#investigating-table-sizes)&thinsp;📒


#### Modifying the fastpath table
This runbook show an example of changing the contents of the
[fastpath table](#fastpath-table)&thinsp;⛁ by running a \"mutation\" query.

> **warning**
> This method creates changes that cannot be reproduced by external
> researchers by [Reprocessing measurements](#reprocessing-measurements)&thinsp;📒. See
> [Reproducibility](#reproducibility)&thinsp;💡

In this example [Signal test](#signal-test)&thinsp;Ⓣ measurements are being
flagged as failed due to <https://github.com/ooni/probe/issues/2627>

Summarize affected measurements with:

``` sql
SELECT test_version, msm_failure, count()
FROM fastpath
WHERE test_name = 'signal' AND measurement_start_time > '2023-11-06T16:00:00'
GROUP BY msm_failure, test_version
ORDER BY test_version ASC
```

> **important**
> `ALTER TABLE …​ UPDATE` starts a
> [mutation](https://clickhouse.com/docs/en/sql-reference/statements/alter#mutations)
> that runs in background.

Check for any running or stuck mutation:

``` sql
SELECT * FROM system.mutations WHERE is_done != 1
```

Start the mutation:

``` sql
ALTER TABLE fastpath
UPDATE
  msm_failure = 't',
  anomaly = 'f',
  scores = '{"blocking_general":0.0,"blocking_global":0.0,"blocking_country":0.0,"blocking_isp":0.0,"blocking_local":0.0,"accuracy":0.0,"msg":"bad test_version"}'
WHERE test_name = 'signal'
AND measurement_start_time > '2023-11-06T16:00:00'
AND msm_failure = 'f'
```

Run the previous `SELECT` queries to monitor the mutation and its
outcome.


### Updating tor targets
See [Tor targets](#tor-targets)&thinsp;🐝 for a general description.

Review the [Ansible](#ansible)&thinsp;🔧 chapter. Checkout the repository and
update the file `ansible/roles/ooni-backend/templates/tor_targets.json`

Commit the changes and deploy as usual:

    ./play deploy-backend.yml --diff -l ams-pg-test.ooni.org -t api -C
    ./play deploy-backend.yml --diff -l ams-pg-test.ooni.org -t api

Test the updated configuration, then:

    ./play deploy-backend.yml --diff -l backend-fsn.ooni.org -t api -C
    ./play deploy-backend.yml --diff -l backend-fsn.ooni.org -t api

git-push the changes.

Implements [Document Tor targets](#document-tor-targets)&thinsp;🐞


### Creating admin API accounts
See [Auth](#auth)&thinsp;🐝 for a description of the API entry points related
to account management.

The API provides entry points to:

 * [get role](https://api.ooni.io/apidocs/#/default/get_api_v1_get_account_role__email_address_)

 * [set role](https://api.ooni.io/apidocs/#/default/post_api_v1_set_account_role).

The latter is implemented
[here](https://github.com/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/api/ooniapi/auth.py#L437).

> **important**
> The default value for API accounts is `user`. For such accounts there is
> no need for a record in the `accounts` table.

To change roles it is required to be authenticated and have a role as
`admin`.

It is also possible to create or update roles by running SQL queries
directly on [ClickHouse](#clickhouse)&thinsp;⚙. This can be necessary to
create the initial `admin` account on a new deployment stage.

A quick way to identify the account ID an user is to extract logs from
the [API](#api)&thinsp;⚙ either from the backend host or using
[Logs from FSN notebook](#logs-from-fsn-notebook)&thinsp;📔

```bash
sudo journalctl --since '5 min ago' -u ooni-api | grep 'SELECT role FROM accounts WHERE account_id' -C5
```

Example output:

    Nov 09 16:03:00 backend-fsn ooni-api[1763457]: DEBUG Query: SELECT role FROM accounts WHERE account_id = '<redacted>'

Then on the database test host:

```bash
clickhouse-client
```

Then in the ClickHouse shell insert a record to give\`admin\` role to
the user. See [Running database queries](#running-database-queries)&thinsp;📒:

```sql
INSERT INTO accounts (account_id, role) VALUES ('<redacted>', 'admin')
```

`accounts` is an EmbeddedRocksDB table with `account_id` as primary key.
No record deduplication is necessary.

To access the new role the user has to log out from web UIs and login
again.

> **important**
> Account IDs are not the same across test and production instances.

This is due to the use of a configuration variable
`ACCOUNT_ID_HASHING_KEY` in the hashing of the email address. The
parameter is read from the API configuration file. The values are
different across deployment stages as a security feature.


### Fastpath runbook

#### Fastpath code changes and deployment
Review [Backend code changes](#backend-code-changes)&thinsp;📒 and
[Backend component deployment](#backend-component-deployment)&thinsp;📒 for changes and deployment of the
backend stack in general.

Also see [Modifying the fastpath table](#modifying-the-fastpath-table)&thinsp;📒

In addition, monitor logs and [Grafana dashboards](#grafana-dashboards)&thinsp;💡
focusing on changes in incoming measurements.

You can use the [The deployer tool](#the-deployer-tool)&thinsp;🔧 tool to perform
deployment and rollbacks of the [Fastpath](#fastpath)&thinsp;⚙.

> **important**
> the fastpath is configured **not** to restart automatically during
> deployment.

Always monitor logs and restart it as needed:

```bash
sudo systemctl restart fastpath
```


#### Fastpath manual deployment
Sometimes it can be useful to run APT directly:

```bash
ssh <host>
sudo apt-get update
apt-cache show fastpath | grep Ver | head -n5
sudo apt-get install fastpath=<version>
```


#### Reprocessing measurements
Reprocess old measurement by running the fastpath manually. This can be
done without shutting down the fastpath instance running on live
measurements.

You can run the fastpath as root or using the fastpath user. Both users
are able to read the configuration file under `/etc/ooni`. The fastpath
will download [Postcans](#postcans)&thinsp;💡 in the local directory.

`fastpath -h` generates:

    usage:
    OONI Fastpath

    See README.adoc

     [-h] [--start-day START_DAY] [--end-day END_DAY]
                                             [--devel] [--noapi] [--stdout] [--debug]
                                             [--db-uri DB_URI]
                                             [--clickhouse-url CLICKHOUSE_URL] [--update]
                                             [--stop-after STOP_AFTER] [--no-write-to-db]
                                             [--keep-s3-cache] [--ccs CCS]
                                             [--testnames TESTNAMES]

    options:
      -h, --help            show this help message and exit
      --start-day START_DAY
      --end-day END_DAY
      --devel               Devel mode
      --noapi               Process measurements from S3 and do not start API feeder
      --stdout              Log to stdout
      --debug               Log at debug level
      --clickhouse-url CLICKHOUSE_URL
                            ClickHouse url
      --stop-after STOP_AFTER
                            Stop after feeding N measurements from S3
      --no-write-to-db      Do not insert measurement in database
      --ccs CCS             Filter comma-separated CCs when feeding from S3
      --testnames TESTNAMES
                            Filter comma-separated test names when feeding from S3 (without
                            underscores)

To run the fastpath manually use:

    ssh <host>
    sudo sudo -u fastpath /bin/bash

    fastpath --help
    fastpath --start-day 2023-08-14 --end-day 2023-08-19 --noapi --stdout

The `--no-write-to-db` option can be useful for testing.

The `--ccs` and `--testnames` flags are useful to selectively reprocess
measurements.

After reprocessing measurements it's recommended to manually deduplicate
the contents of the `fastpath` table. See
[Fastpath deduplication](#fastpath-deduplication)&thinsp;📒

> **note**
> it is possible to run multiple `fastpath` processes using
> <https://www.gnu.org/software/parallel/> with different time ranges.
> Running the reprocessing under `byobu` is recommended.

The fastpath will pull [Postcans](#postcans)&thinsp;💡 from S3. See
[Feed fastpath from JSONL](#feed-fastpath-from-jsonl)&thinsp;🐞 for possible speedup.


#### Fastpath monitoring
The fastpath pipeline can be monitored using the
[Fastpath dashboard](#dash:api_fp) and [API and fastpath](#api-and-fastpath)&thinsp;📊.

Also follow real-time process using:

    sudo journalctl -f -u fastpath


### Android probe release runbook
This runbook is meant to help coordinate Android probe releases between
the probe and backend developers and public announcements. It does not
contain detailed instructions for individual components.

Also see the [Measurement drop runbook](#measurement-drop-tutorial)&thinsp;📒.


Roles: \@probe, \@backend, \@media


#### Android pre-release
\@probe: drive the process involving the other teams as needed. Create
calendar events to track the next steps. Run the probe checklist
<https://docs.google.com/document/d/1S6X5DqVd8YzlBLRvMFa4RR6aGQs8HSXfz8oGkKoKwnA/edit>

\@backend: review
<https://jupyter.ooni.org/view/notebooks/jupycron/autorun_android_probe_release.html>
and
<https://grafana.ooni.org/d/l-MQSGonk/api-and-fastpath-multihost?orgId=1&refresh=5s&var-avgspan=8h&var-host=backend-fsn.ooni.org&from=now-30d&to=now>
for long-term trends


#### Android release
\@probe: release the probe for early adopters

\@backend: monitor
<https://jupyter.ooni.org/view/notebooks/jupycron/autorun_android_probe_release.html>
frequently during the first 24h and report any drop on
[Slack](#slack)&thinsp;🔧

\@probe: wait at least 24h then release the probe for all users

\@backend: monitor
<https://jupyter.ooni.org/view/notebooks/jupycron/autorun_android_probe_release.html>
daily for 14 days and report any drop on [Slack](#slack)&thinsp;🔧

\@probe: wait at least 24h then poke \@media to announce the release

(<https://github.com/ooni/backend/wiki/Runbooks:-Android-Probe-Release>


### CLI probe release runbook
This runbook is meant to help coordinate CLI probe releases between the
probe and backend developers and public announcements. It does not
contain detailed instructions for individual components.

Roles: \@probe, \@backend, \@media


#### CLI pre-release
\@probe: drive the process involving the other teams as needed. Create
calendar events to track the next steps. Run the probe checklist and
review the CI.

\@backend: review
\[jupyter\](<https://jupyter.ooni.org/view/notebooks/jupycron/autorun_cli_probe_release.html>)
and
\[grafana\](<https://grafana.ooni.org/d/l-MQSGonk/api-and-fastpath-multihost?orgId=1&refresh=5s&var-avgspan=8h&var-host=backend-fsn.ooni.org&from=now-30d&to=now>)
for long-term trends


#### CLI release
\@probe: release the probe for early adopters

\@backend: monitor
\[jupyter\](<https://jupyter.ooni.org/view/notebooks/jupycron/autorun_cli_probe_release.html>)
frequently during the first 24h and report any drop on
[Slack](#slack)&thinsp;🔧

\@probe: wait at least 24h then release the probe for all users

\@backend: monitor
\[jupyter\](<https://jupyter.ooni.org/view/notebooks/jupycron/autorun_cli_probe_release.html>)
daily for 14 days and report any drop on [Slack](#slack)&thinsp;🔧

\@probe: wait at least 24h then poke \@media to announce the release


### Investigating heavy aggregation queries runbook
In the following scenario the [Aggregation and MAT](#aggregation-and-mat)&thinsp;🐝 API is
experiencing query timeouts impacting users.

Reproduce the issue by setting a large enough time span on the MAT,
e.g.:
<https://explorer.ooni.org/chart/mat?test_name=web_connectivity&axis_x=measurement_start_day&since=2023-10-15&until=2023-11-15&time_grain=day>

Click on the link to JSON, e.g.
<https://api.ooni.io/api/v1/aggregation?test_name=web_connectivity&axis_x=measurement_start_day&since=2023-01-01&until=2023-11-15&time_grain=day>

Review the [backend-fsn.ooni.org](#backend-fsn.ooni.org)&thinsp;🖥 metrics on
<https://grafana.ooni.org/d/M1rOa7CWz/netdata?orgId=1&var-instance=backend-fsn.ooni.org:19999>
(see [Netdata-specific dashboard](#netdata-specific-dashboard)&thinsp;📊 for details)

Also review the [API and fastpath](#api-and-fastpath)&thinsp;📊 dashboard, looking at
CPU load, disk I/O, query time, measurement flow.

Also see [Aggregation cache monitoring](#aggregation-cache-monitoring)&thinsp;🐍

Refresh and review the charts on the [ClickHouse queries notebook](#clickhouse-queries-notebook)&thinsp;📔.

In this instance frequent calls to the aggregation API are found.

Review the summary of the API quotas. See
[Calling the API manually](#calling-the-api-manually)&thinsp;📒 for details:

    $ http https://api.ooni.io/api/_/quotas_summary Authorization:'Bearer <mytoken>'

Log on [backend-fsn.ooni.org](#backend-fsn.ooni.org)&thinsp;🖥 and review the logs:

    backend-fsn:~$ sudo journalctl --since '5 min ago'

Summarize the subnets calling the API:

    backend-fsn:~$ sudo journalctl --since '5 hour ago' -u ooni-api -u nginx | grep aggreg | cut -d' ' -f 8 | sort | uniq -c | sort -nr | head

    807 <redacted subnet>
    112 <redacted subnet>
     92 <redacted subnet>
     38 <redacted subnet>
     16 <redacted subnet>
     15 <redacted subnet>
     11 <redacted subnet>
     11 <redacted subnet>
     10 <redacted subnet>

To block IP addresses or subnets see [Nginx](#nginx)&thinsp;⚙ or
[HaProxy](#haproxy)&thinsp;⚙, then configure the required file in
[Ansible](#ansible)&thinsp;🔧 and deploy.

Also see [Limiting scraping](#limiting-scraping)&thinsp;📒.


### Aggregation cache monitoring
To monitor cache hit/miss ratio using StatsD metrics the following
script can be run as needed.

See [Metrics list](#metrics-list)&thinsp;💡.

``` python
import subprocess

import statsd
metrics = statsd.StatsClient('localhost', 8125)

def main():
    cmd = "sudo journalctl --since '5 min ago' -u nginx | grep 'GET /api/v1/aggregation' | cut -d ' ' -f 10 | sort | uniq -c"
    out = subprocess.check_output(cmd, shell=True)
    for line in out.splitlines():
        cnt, name = line.strip().split()
        name = name.decode()
        metrics.gauge(f"nginx_aggregation_cache_{name}", int(cnt))

if __name__ == '__main__':
    main()
```


### Limiting scraping
Aggressive bots and scrapers can be limited using a combination of
methods. Listed below ordered starting from the most user-friendly:

1.  Reduce the impact on the API (CPU, disk I/O, memory usage) by
    caching the results.

2.  [Rate limiting and quotas](#rate-limiting-and-quotas)&thinsp;🐝 already built in the API. It
    might need lowering of the quotas.

3.  Adding API entry points to [Robots.txt](#robots.txt)&thinsp;🐝

4.  Adding specific `User-Agent` entries to [Robots.txt](#robots.txt)&thinsp;🐝

5.  Blocking IP addresses or subnets in the [Nginx](#nginx)&thinsp;⚙ or
    [HaProxy](#haproxy)&thinsp;⚙ configuration files

To add caching to the API or increase the expiration times:

1.  Identify API calls that cause significant load. [Nginx](#nginx)&thinsp;⚙
    is configured to log timing information for each HTTP request. See
    [Logs investigation notebook](#logs-investigation-notebook)&thinsp;📔 for examples. Also see
    [Logs from FSN notebook](#logs-from-fsn-notebook)&thinsp;📔 and
    [ClickHouse instance for logs](#clickhouse-instance-for-logs)&thinsp;⚙. Additionally,
    [Aggregation cache monitoring](#aggregation-cache-monitoring)&thinsp;🐍 can be tweaked for the present use-case.

2.  Implement caching or increase expiration times across the API
    codebase. See [API cache](#api-cache)&thinsp;💡 and
    [Purging Nginx cache](#purging-nginx-cache)&thinsp;📒.

3.  Monitor the improvement in terms of cache hit VS cache miss ratio.

> **important**
> Caching can be applied selectively for API requests that return rapidly
> changing data VS old, stable data. See [Aggregation and MAT](#aggregation-and-mat)&thinsp;🐝
> for an example.

To update the quotas edit the API here
<https://github.com/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/api/ooniapi/app.py#L187>
and deploy as usual.

To update the `robots.txt` entry point see [Robots.txt](#robots.txt)&thinsp;🐝 and
edit the API here
<https://github.com/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/api/ooniapi/pages/>*init*.py#L124
and deploy as usual

To block IP addresses or subnets see [Nginx](#nginx)&thinsp;⚙ or
[HaProxy](#haproxy)&thinsp;⚙, then configure the required file in
[Ansible](#ansible)&thinsp;🔧 and deploy.


### Calling the API manually
To make HTTP calls to the API manually you'll need to extact a JWT from
the browser, sometimes with admin rights.

In Firefox, authenticate against <https://test-lists.ooni.org/> , then
open Inspect \>\> Storage \>\> Local Storage \>\> Find
`{"token": "<mytoken>"}`

Extract the token ascii-encoded string without braces nor quotes.

Call the API using [httpie](https://httpie.io/) with:

    $ http https://api.ooni.io/<path> Authorization:'Bearer <mytoken>'

E.g.:

    $ http https://api.ooni.io/api/_/quotas_summary Authorization:'Bearer <mytoken>'

> **note**
> Do not leave whitespaces after \"Authorization:\"


### Build, deploy, rollback

Host deployments are done with the
[sysadmin repo](https://github.com/ooni/sysadmin)

For component updates a deployment pipeline is used:

Look at the \[Status
dashboard\](<https://github.com/ooni/backend/wiki/Backend>) - be aware
of badge image caching


### The deployer tool
Deployments can be performed with a tool that acts as a frontend for
APT. It implements a simple Continuous Delivery workflow from CLI. It
does not require running a centralized CD pipeline server (e.g. like
<https://www.gocd.org/>)

The tool is hosted on the backend repository together with its
configuration file for simplicity:
<https://github.com/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/deployer>

At start time it traverses the path from the current working directory
back to root until it finds a configuration file named deployer.ini This
allows using different deployment pipelines stored in configuration
files across different repositories and subdirectories.

The tool connects to the hosts to perform deployments and requires sudo
rights. It installs Debian packages from repositories already configured
on the hosts.

It runs `apt-get update` and then `apt-get install …​` to update or
rollback packages. By design, it does not interfere with manual
execution of apt-get or through tools like [Ansible](#ansible)&thinsp;🔧.
This means operators can log on a host to do manual upgrade or rollback
of packages without breaking the deployer tool.

The tool depends only on the `python3-apt` package.

Here is a configuration file example, with comments:

``` ini
[environment]
## Location on the path where SVG badges are stored
badges_path = /var/www/package_badges


## List of packages that are handled by the deployer, space separated
deb_packages = ooni-api fastpath analysis detector


## List of deployment stage names, space separated, from the least to the most critical
stages = test hel prod


## For each stage a block named stage:<stage_name> is required.
## The block lists the stage hosts.


## Example of an unused stage (not list under stages)
[stage:alpha]
hosts = localhost

[stage:test]
hosts = ams-pg-test.ooni.org

[stage:hel]
hosts = backend-hel.ooni.org

[stage:prod]
hosts = backend-fsn.ooni.org
```

By running the tool without any argument it will connect to the hosts
from the configuration file and print a summary of the installed
packages, for example:

``` bash
$ deployer

     Package               test                   prod
ooni-api               1.0.79~pr751-194       1.0.79~pr751-194
fastpath               0.81~pr748-191     ►►  0.77~pr705-119
analysis               1.9~pr659-61       ⚠   1.10~pr692-102
detector               0.3~pr651-98           0.3~pr651-98
```

The green arrows between two package versions indicates that the version
on the left side is higher than the one on the right side. This means
that a rollout is pending. In the example the fastpath package on the
\"prod\" stage can be updated.

A red warning sign indicates that the version on the right side is
higher than the one on the left side. During a typical continuous
deployment workflow version numbers should always increment The rollout
should go from left to right, aka from the least critical stage to the
most critical stage.

Deploy/rollback a given version on the \"test\" stage:

``` bash
./deployer deploy ooni-api test 0.6~pr194-147
```

Deploy latest build on the first stage:

``` bash
./deployer deploy ooni-api
```

Deploy latest build on a given stage. This usage is not recommended as
it deploys the latest build regardless of what is currently running on
previous stages.

``` bash
./deployer deploy ooni-api prod
```

The deployer tool can also generate SVG badges that can then served by
[Nginx](#nginx)&thinsp;⚙ or copied elsewhere to create a status dashboard.

Example:

![badge](../../../assets/images-backend/badge.png)

Update all badges with:

``` bash
./deployer refresh_badges
```


### Adding new tests
This runbook describes how to add support for a new test in the
[Fastpath](#fastpath)&thinsp;⚙.

Review [Backend code changes](#backend-code-changes)&thinsp;📒, then update
[fastpath core](https://github.com/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/fastpath/fastpath/core.py)
to add a scoring function.

See for example `def score_torsf(msm: dict) → dict:`

Also add an `if` block to the `def score_measurement(msm: dict) → dict:`
function to call the newly created function.

Finish by adding a new test to the `score_measurement` function and
adding relevant integration tests.

Run the integration tests locally.

Update the
[api](https://github.rom/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/api/ooniapi/measurements.py#L491)
if needed.

Deploy on [ams-pg-test.ooni.org](#ams-pg-test.ooni.org)&thinsp;🖥 and run end-to-end tests
using real probes.


### Adding support for a new test key
This runbook describes how to modify the [Fastpath](#fastpath)&thinsp;⚙
and the [API](#api)&thinsp;⚙ to extract, process, store and publish a new measurement
field.

Start with adding a new column to the [fastpath table](#fastpath-table)&thinsp;⛁
by following [Adding a new column to the fastpath](#adding-a-new-column-to-the-fastpath)&thinsp;📒.

Add the column to the local ClickHouse instance used for tests and
[ams-pg-test.ooni.org](#ams-pg-test.ooni.org)&thinsp;🖥.

Update <https://github.com/ooni/backend/blob/0ec9fba0eb9c4c440dcb7456f2aab529561104ae/api/tests/integ/clickhouse_1_schema.sql> as described in
[Continuous Deployment: Database schema changes](#continuous-deployment:-database-schema-changes)&thinsp;💡

Add support for the new field in the fastpath `core.py` and `db.py` modules
and related tests.
See https://github.com/ooni/backend/pull/682 for a comprehensive example.

Run tests locally, then open a draft pull request and ensure the CI tests are
running successfully.

If needed, the current pull request can be reviewed and deployed without modifying the API to expose the new column. This allows processing data sooner while the API is still being worked on.

Add support for the new column in the API. The change depends on where and how the
new value is to be published.
See <https://github.com/ooni/backend/commit/ae2097498ec4d6a271d8cdca9d68bd277a7ac19d#diff-4a1608b389874f2c35c64297e9c676dffafd49b9ba80e495a703ba51d2ebd2bbL359> for a generic example of updating an SQL query in the API and updating related tests.

Deploy the changes on test and pre-production stages after creating the new column in the database.
See [The deployer tool](#the-deployer-tool)&thinsp;🔧 for details.

Perform end-to-end tests with real probes and [Public and private web UIs](#public-and-private-web-uis)&thinsp;💡 as needed.

Complete the pull request and deploy to production.


## Increasing the disk size on a dedicated host

Below are some notes on how to resize the disks when a new drive is added to
our dedicated hosts:

```
fdisk /dev/nvme3n1
# create gpt partition table and new RAID 5 (label 42) partition using the CLI
mdadm --manage /dev/md3 --add /dev/nvme3n1p1
cat /proc/mdstat
# Take note of the volume count (4) and validate that nvme3n1p1 is marked as spare ("S")
mdadm --grow --raid-devices=4 /dev/md3
```

```
# resize2fs /dev/md3
# df -h | grep md3
/dev/md3        2.6T  1.2T  1.3T  48% /
```

## Replicating MergeTree tables

Notes on how to go about converting a MergeTree family table to a replicated table, while minimizing downtime.

See the following links for more information:

- https://kb.altinity.com/altinity-kb-setup-and-maintenance/altinity-kb-converting-mergetree-to-replicated/
- https://clickhouse.com/docs/en/operations/system-tables/replicas
- https://clickhouse.com/docs/en/architecture/replication#verify-that-clickhouse-keeper-is-running
- https://clickhouse.com/docs/en/engines/table-engines/mergetree-family/replication
- https://clickhouse.com/docs/en/operations/server-configuration-parameters/settings

### Workflow

You should first create the replicated database cluster following the
instructions at the [clickhouse docs](https://clickhouse.com/docs/en/architecture/replication).

The ooni-devops repo has a role called `oonidata_clickhouse` that does that by using the `clickhouse` role (`ansible/roles/clickhouse`, vendored from [idealista/clickhouse_role](https://github.com/idealista/clickhouse_role)).

Once the cluster is created you can proceed with creating a DATABASE on the cluster by running:

```
CREATE DATABASE ooni ON CLUSTER oonidata_cluster
```

There are now a few options to go about doing this:

1. You just create the new replicated tables and perform a copy into the destination database by running on the source database the following:

```
INSERT INTO FUNCTION
remote('destination-database.ooni.nu', 'obs_web', 'USER', 'PASSWORD')
SELECT * from obs_web
```

This will require duplicating the data and might not be feasible.

2. If you already have all the data setup on one host and you just want to convert the database into a replicate one, you can do the following:

We assume there are 2 tables: `obs_web_bak` (which is the source table) and
`obs_web` which is the destination table. We also assume a single shard and
multiple replicas.

First create the destination replicated table. To retrieve the table create query you can run:

```sql
select create_table_query
from system.tables
where database = 'default' and table = 'obs_web'
```

You should then modify the table to make use of the `ReplicateReplacingMergeTree` engine:

```sql
CREATE TABLE ooni.obs_web (`measurement_uid` String, `observation_idx` UInt16, `input` Nullable(String), `report_id` String, `measurement_start_time` DateTime64(3, 'UTC'), `software_name` String, `software_version` String, `test_name` String, `test_version` String, `bucket_date` String, `probe_asn` UInt32, `probe_cc` String, `probe_as_org_name` String, `probe_as_cc` String, `probe_as_name` String, `network_type` String, `platform` String, `origin` String, `engine_name` String, `engine_version` String, `architecture` String, `resolver_ip` String, `resolver_asn` UInt32, `resolver_cc` String, `resolver_as_org_name` String, `resolver_as_cc` String, `resolver_is_scrubbed` UInt8, `resolver_asn_probe` UInt32, `resolver_as_org_name_probe` String, `created_at` Nullable(DateTime('UTC')), `target_id` Nullable(String), `hostname` Nullable(String), `transaction_id` Nullable(UInt16), `ip` Nullable(String), `port` Nullable(UInt16), `ip_asn` Nullable(UInt32), `ip_as_org_name` Nullable(String), `ip_as_cc` Nullable(String), `ip_cc` Nullable(String), `ip_is_bogon` Nullable(UInt8), `dns_query_type` Nullable(String), `dns_failure` Nullable(String), `dns_engine` Nullable(String), `dns_engine_resolver_address` Nullable(String), `dns_answer_type` Nullable(String), `dns_answer` Nullable(String), `dns_answer_asn` Nullable(UInt32), `dns_answer_as_org_name` Nullable(String), `dns_t` Nullable(Float64), `tcp_failure` Nullable(String), `tcp_success` Nullable(UInt8), `tcp_t` Nullable(Float64), `tls_failure` Nullable(String), `tls_server_name` Nullable(String), `tls_version` Nullable(String), `tls_cipher_suite` Nullable(String), `tls_is_certificate_valid` Nullable(UInt8), `tls_end_entity_certificate_fingerprint` Nullable(String), `tls_end_entity_certificate_subject` Nullable(String), `tls_end_entity_certificate_subject_common_name` Nullable(String), `tls_end_entity_certificate_issuer` Nullable(String), `tls_end_entity_certificate_issuer_common_name` Nullable(String), `tls_end_entity_certificate_san_list` Array(String), `tls_end_entity_certificate_not_valid_after` Nullable(DateTime64(3, 'UTC')), `tls_end_entity_certificate_not_valid_before` Nullable(DateTime64(3, 'UTC')), `tls_certificate_chain_length` Nullable(UInt16), `tls_certificate_chain_fingerprints` Array(String), `tls_handshake_read_count` Nullable(UInt16), `tls_handshake_write_count` Nullable(UInt16), `tls_handshake_read_bytes` Nullable(UInt32), `tls_handshake_write_bytes` Nullable(UInt32), `tls_handshake_last_operation` Nullable(String), `tls_handshake_time` Nullable(Float64), `tls_t` Nullable(Float64), `http_request_url` Nullable(String), `http_network` Nullable(String), `http_alpn` Nullable(String), `http_failure` Nullable(String), `http_request_body_length` Nullable(UInt32), `http_request_method` Nullable(String), `http_runtime` Nullable(Float64), `http_response_body_length` Nullable(Int32), `http_response_body_is_truncated` Nullable(UInt8), `http_response_body_sha1` Nullable(String), `http_response_status_code` Nullable(UInt16), `http_response_header_location` Nullable(String), `http_response_header_server` Nullable(String), `http_request_redirect_from` Nullable(String), `http_request_body_is_truncated` Nullable(UInt8), `http_t` Nullable(Float64), `probe_analysis` Nullable(String))
ENGINE = ReplicatedReplacingMergeTree(
'/clickhouse/{cluster}/tables/{database}/{table}/{shard}',
'{replica}'
)
PARTITION BY concat(substring(bucket_date, 1, 4), substring(bucket_date, 6, 2))
PRIMARY KEY (measurement_uid, observation_idx)
ORDER BY (measurement_uid, observation_idx, measurement_start_time, probe_cc, probe_asn) SETTINGS index_granularity = 8192
```

Check all the partitions that exist for the source table and produce ALTER queries to map them from the source to the destination:

```sql
SELECT DISTINCT 'ALTER TABLE ooni.obs_web ATTACH PARTITION ID \'' || partition_id || '\' FROM obs_web_bak;' from system.parts WHERE table = 'obs_web_bak' AND active;
```

While you are running the following, you should stop all merges by running:

```sql
SYSTEM STOP MERGES;
```

This can then be scripted like so:

```sh
clickhouse-client -q "SELECT DISTINCT 'ALTER TABLE ooni.obs_web ATTACH PARTITION ID \'' || partition_id || '\' FROM obs_web_bak;' from system.parts WHERE table = 'obs_web_bak' format TabSeparatedRaw" | clickhouse-client -u write --password XXXX -mn
```

You will now have a replicated table existing on one of the replicas.

Then you shall for each other replica in the set manually create the table, but this time pass in it explicitly the zookeeper path.

You can get the zookeeper path by running the following on the first replica you have setup

```sql
SELECT zookeeper_path FROM system.replicas WHERE table = 'obs_web';
```

For each replica you will then have to create the tables like so:

```sql
CREATE TABLE ooni.obs_web (`measurement_uid` String, `observation_idx` UInt16, `input` Nullable(String), `report_id` String, `measurement_start_time` DateTime64(3, 'UTC'), `software_name` String, `software_version` String, `test_name` String, `test_version` String, `bucket_date` String, `probe_asn` UInt32, `probe_cc` String, `probe_as_org_name` String, `probe_as_cc` String, `probe_as_name` String, `network_type` String, `platform` String, `origin` String, `engine_name` String, `engine_version` String, `architecture` String, `resolver_ip` String, `resolver_asn` UInt32, `resolver_cc` String, `resolver_as_org_name` String, `resolver_as_cc` String, `resolver_is_scrubbed` UInt8, `resolver_asn_probe` UInt32, `resolver_as_org_name_probe` String, `created_at` Nullable(DateTime('UTC')), `target_id` Nullable(String), `hostname` Nullable(String), `transaction_id` Nullable(UInt16), `ip` Nullable(String), `port` Nullable(UInt16), `ip_asn` Nullable(UInt32), `ip_as_org_name` Nullable(String), `ip_as_cc` Nullable(String), `ip_cc` Nullable(String), `ip_is_bogon` Nullable(UInt8), `dns_query_type` Nullable(String), `dns_failure` Nullable(String), `dns_engine` Nullable(String), `dns_engine_resolver_address` Nullable(String), `dns_answer_type` Nullable(String), `dns_answer` Nullable(String), `dns_answer_asn` Nullable(UInt32), `dns_answer_as_org_name` Nullable(String), `dns_t` Nullable(Float64), `tcp_failure` Nullable(String), `tcp_success` Nullable(UInt8), `tcp_t` Nullable(Float64), `tls_failure` Nullable(String), `tls_server_name` Nullable(String), `tls_version` Nullable(String), `tls_cipher_suite` Nullable(String), `tls_is_certificate_valid` Nullable(UInt8), `tls_end_entity_certificate_fingerprint` Nullable(String), `tls_end_entity_certificate_subject` Nullable(String), `tls_end_entity_certificate_subject_common_name` Nullable(String), `tls_end_entity_certificate_issuer` Nullable(String), `tls_end_entity_certificate_issuer_common_name` Nullable(String), `tls_end_entity_certificate_san_list` Array(String), `tls_end_entity_certificate_not_valid_after` Nullable(DateTime64(3, 'UTC')), `tls_end_entity_certificate_not_valid_before` Nullable(DateTime64(3, 'UTC')), `tls_certificate_chain_length` Nullable(UInt16), `tls_certificate_chain_fingerprints` Array(String), `tls_handshake_read_count` Nullable(UInt16), `tls_handshake_write_count` Nullable(UInt16), `tls_handshake_read_bytes` Nullable(UInt32), `tls_handshake_write_bytes` Nullable(UInt32), `tls_handshake_last_operation` Nullable(String), `tls_handshake_time` Nullable(Float64), `tls_t` Nullable(Float64), `http_request_url` Nullable(String), `http_network` Nullable(String), `http_alpn` Nullable(String), `http_failure` Nullable(String), `http_request_body_length` Nullable(UInt32), `http_request_method` Nullable(String), `http_runtime` Nullable(Float64), `http_response_body_length` Nullable(Int32), `http_response_body_is_truncated` Nullable(UInt8), `http_response_body_sha1` Nullable(String), `http_response_status_code` Nullable(UInt16), `http_response_header_location` Nullable(String), `http_response_header_server` Nullable(String), `http_request_redirect_from` Nullable(String), `http_request_body_is_truncated` Nullable(UInt8), `http_t` Nullable(Float64), `probe_analysis` Nullable(String))
ENGINE = ReplicatedReplacingMergeTree(
'/clickhouse/oonidata_cluster/tables/ooni/obs_web/01',
'{replica}'
)
PARTITION BY concat(substring(bucket_date, 1, 4), substring(bucket_date, 6, 2))
PRIMARY KEY (measurement_uid, observation_idx)
ORDER BY (measurement_uid, observation_idx, measurement_start_time, probe_cc, probe_asn) SETTINGS index_granularity = 8192
```

You will then have to manually copy the data over to the destination replica from the source.

The data lives inside of `/var/lib/clickhouse/data/{database_name}/{table_name}`

Once the data has been copied over you should now have replicated the data and you can resume merges on all database by running:

```sql
SYSTEM START MERGES;
```

### Creating tables on clusters

```sql
CREATE TABLE ooni.obs_web_ctrl ON CLUSTER oonidata_cluster
(`measurement_uid` String, `observation_idx` UInt16, `input` Nullable(String), `report_id` String, `measurement_start_time` DateTime64(3, 'UTC'), `software_name` String, `software_version` String, `test_name` String, `test_version` String, `bucket_date` String, `hostname` String, `created_at` Nullable(DateTime64(3, 'UTC')), `ip` String, `port` Nullable(UInt16), `ip_asn` Nullable(UInt32), `ip_as_org_name` Nullable(String), `ip_as_cc` Nullable(String), `ip_cc` Nullable(String), `ip_is_bogon` Nullable(UInt8), `dns_failure` Nullable(String), `dns_success` Nullable(UInt8), `tcp_failure` Nullable(String), `tcp_success` Nullable(UInt8), `tls_failure` Nullable(String), `tls_success` Nullable(UInt8), `tls_server_name` Nullable(String), `http_request_url` Nullable(String), `http_failure` Nullable(String), `http_success` Nullable(UInt8), `http_response_body_length` Nullable(Int32))
ENGINE = ReplicatedReplacingMergeTree(
'/clickhouse/{cluster}/tables/{database}/{table}/{shard}',
'{replica}'
)
PARTITION BY concat(substring(bucket_date, 1, 4), substring(bucket_date, 6, 2))
PRIMARY KEY (measurement_uid, observation_idx) ORDER BY (measurement_uid, observation_idx, measurement_start_time, hostname) SETTINGS index_granularity = 8192
```

### Upgrading ClickHouse

ClickHouse is upgraded one hop at a time, along the plan of the upgrade test in
ooni/devops#477 (for #437), whose next hop `ansible/roles/clickhouse/tests/upgrade/next_version`
names:

1. Change `clickhouse_version` in `ansible/group_vars/clickhouse/vars.yml` in a PR. CI
   (`test_clickhouse_upgrade.yml`) rolls that bump out on a test cluster, one host at a time,
   and shows what each step looks like.
2. Deploy one host at a time, and look at the cluster before going on to the next:
   ```
   ./play deploy-clickhouse.yml -l data1.htz-fsn.prod.ooni.nu --diff -i inventory
   ```
   The role installs the new packages, pins them to the new version in
   `/etc/apt/preferences.d/clickhouse` (so `apt upgrade` can't move them), restarts
   ClickHouse, fails unless the server then runs `clickhouse_version`, and waits until none
   of its replicated tables is read-only, i.e. until it's back in Keeper.

Until every replica has been upgraded, some hops log errors from the replicas that run the
other version; finish the rollout rather than leaving the cluster half upgraded.

### Adding and removing a replica

The cluster's replicas are defined in `ansible/group_vars/clickhouse/vars.yml`:
`clickhouse_remote_servers` (the replicas of `oonidata_cluster`) and `clickhouse_macros` (each
host's `shard` and `replica`). `ansible/roles/oonidata_clickhouse/tests/run.sh` does all of this
on containers.

To add a replica, e.g. `data4.htz-fsn.prod.ooni.nu` as `clickhouse4.prod.ooni.io`:

1. Add the host to the inventory's `[clickhouse]` group and to `deploy-clickhouse.yml`'s hosts,
   a replica to `clickhouse_remote_servers`, and a macro with an unused replica name
   (`<replica>04</replica>`) to `clickhouse_macros`. It doesn't join Keeper unless it's also
   added to `clickhouse_keeper` and `clickhouse_zookeeper`.
2. Deploy the existing replicas one at a time, then the new one:
   ```
   ./play deploy-clickhouse.yml -l data1.htz-fsn.prod.ooni.nu --diff -i inventory
   ```
   On the new host, `oonidata_clickhouse` creates the `ooni` database from
   `scripts/cluster-migration/schema.sql`, and its replicated tables fetch their data from the
   other replicas. Tables that aren't replicated start empty. Only migrations change the
   database of a replica that has it. If loading `schema.sql` fails, the deploy stops with
   ClickHouse's error and leaves the database as it is: once the cause is fixed, load it by
   hand on that host (its statements are `IF NOT EXISTS`, so it only creates what's missing):
   ```
   sed 's/ ON CLUSTER [a-z_]*//' scripts/cluster-migration/schema.sql | ssh data4.htz-fsn.prod.ooni.nu \
     sudo clickhouse-client --config-file /etc/clickhouse-client/ansible-admin.xml --database ooni --multiquery
   ```

A new cluster has no Keeper quorum until two of its three hosts run, so deploy its hosts
with `--skip-tags clickhouse_schema` first, then once more with `--tags clickhouse_schema` to
create the `ooni` database on each.

To remove a replica:

1. Remove it from `clickhouse_remote_servers` and `clickhouse_macros`, and deploy the remaining
   replicas one at a time.
2. Stop ClickHouse on the removed host, then remove its replica from Keeper, on any other replica:
   ```sql
   SYSTEM DROP REPLICA '04'
   ```
   If it refuses with "because it's active", wait for the host's Keeper session to expire and retry.

A re-imaged replica that keeps its name must also be dropped from Keeper before it's deployed
again, or creating its replicated tables fails because the replica already exists.

### Adding users to notebook server

In order to add new users to the jupyterlab notebook server hosted
`notebook.ooni.org` the steps are:

1. Open a PR adding an entry to this list:
   https://github.com/ooni/devops/blob/main/ansible/host_vars/notebook.ooni.org (we need ssh key, email and username)
2. An OONI core team member will run:
```
./play deploy-bootstrap.yml -l notebook.ooni.org --diff -i inventory
```
3. An OONI core team member logs into `notebook.ooni.org` and runs:
```
sudo passwd NEWUSERNAME
```
and sets the password of the new user to a randomly generated password prefixed with the string `CHANGEME`
4. This password is sent privately to the new user and they are told to login via ssh using their key to update the password
5. This user is now able to login with the password they have chosen via https://notebook.ooni.org/

### Reprocessing data

In order to reprocess older data the steps are:

1. Update oonipipeline on the airflow host to the latest version by running the `deploy-airflow.yml` playbook:
```
./play deploy-airflow.yml --diff -i inventory
```

2. Trigger the main run task, preferrably under tmux, on the airflow host (airflow.prod.ooni.io):
```
CONFIG_FILE=/etc/ooni/pipeline/oonipipeline-config.toml /opt/miniconda/bin/python -m oonipipeline.main run --start-at 2025-01-01 --end-at 2025-02-01
```

3. Wait for it to converge and then verify that there are no duplicates left around by running:
```
CONFIG_FILE=/etc/ooni/pipeline/oonipipeline-config.toml /opt/miniconda/bin/python -m oonipipeline.main run check-duplicates --start-at 2025-01-01 --end-at 2025-02-01
```

If there are duplicate you can prune them with:
```
CONFIG_FILE=/etc/ooni/pipeline/oonipipeline-config.toml /opt/miniconda/bin/python -m oonipipeline.main run check-duplicates --start-at 2025-01-01 --end-at 2025-02-01 --optimize
```

## Adding External Users to the Notebooks Server

Some users may request access to the notebooks server for research purposes. This allows them to access the ClickHouse database through a research-friendly interface. We can provide access by creating an account for them.

The notebooks server uses the system’s actual user accounts to authenticate access to the Jupyter web interface. To create a user, we usually create a corresponding system account on the server. The process is as follows:

1. Create a new user.
2. Set their default password.
3. Configure the account so that the password must be changed on the next login.
4. Ask them to log in once to update their password.
5. They can then log in to [notebook.ooni.org](https://notebook.ooni.org) with their new password.

### Procedure

0. Ask the person requesting a new account for the following details: **name**, **username** (used to log in to the server), and **SSH key**.
1. Create a new user entry in the [notebook server’s host vars](https://github.com/ooni/devops/blob/main/ansible/host_vars/notebook.ooni.org). Remember to also add the username to the `non_admin_usernames` variable
2. In the `ansible` directory, run:

   ```
   ./play -i inventory deploy-bootstrap.yml -l notebook.ooni.org --diff
   ```
3. Log in to `notebook.ooni.org` via SSH.
4. Set the default password for the new user using:

   ```
   sudo passwd <username>
   ```
5. Expire the password using:

   ```
   sudo passwd -e <username>
   ```

   This will force the user to update their password on the next login.
6. Ask the user to SSH into the notebooks server; this action will prompt them to change their password.
7. They are now able to log in to [notebook.ooni.org](https://notebook.ooni.org).
