# research

[marimohub](https://marimohub.docs.marimo.io/) on https://research.ooni.org, with
[Pocket ID](https://pocket-id.org/) on https://id.research.ooni.org for login,
Cloudflare R2 for storage and Caddy for TLS. It all runs with podman-compose
from `/opt/research`, with rootless podman as the `research` user.

## First deploy

The OpenID client can only be created once Pocket ID is running, so this takes
two runs.

1. Create an R2 bucket called `ooni-research` and an API token that can read and
   write to it.
2. Create these SSM parameters in the prod account, under
   `/oonidevops/secrets/research/`:

   | name                       | value                                           |
   | -------------------------- | ----------------------------------------------- |
   | `r2_endpoint`              | `https://<account_id>.r2.cloudflarestorage.com` |
   | `r2_access_key_id`         | from the R2 API token                           |
   | `r2_secret_access_key`     | from the R2 API token                           |
   | `session_secret`           | `openssl rand -base64 32`                       |
   | `pocket_id_encryption_key` | `openssl rand -base64 32`                       |
   | `oidc_client_id`           | `changeme` for now                              |
   | `oidc_client_secret`       | `changeme` for now                              |

   `clickhouse_notebook_password`, one level up, is already there for the
   ClickHouse cluster.

3. Let research1 through the firewall of the ClickHouse servers, or the
   ClickHouse container will keep restarting:
   `./play deploy-clickhouse.yml -i inventory --tags nftables`
4. Apply terraform, so that Caddy can get its certificates, then run
   `deploy-research.yml`.
5. Right away, create the admin account on https://id.research.ooni.org/signup/setup:
   until then anyone can.
6. In Pocket ID create an OIDC client with the callback URL
   `https://research.ooni.org/api/auth/callback` and allow the groups
   that should have access to it.
7. Put the client ID and secret in SSM and run `deploy-research.yml` again.

marimohub rejects users whose email is not marked as verified in Pocket ID.

## ClickHouse

Notebooks can query every table that the `notebook` user can read on
clickhouse1.prod.ooni.io through `localhost`, on port 8123 (HTTP) or 9000
(native), with no user or password. It is read-only and the default database is
`ooni`:

```python
import clickhouse_connect
client = clickhouse_connect.get_client(host="localhost")
client.query_df("SELECT probe_cc, count() FROM obs_web GROUP BY probe_cc")
```

The list of tables and their columns is read when the container starts. If they
change on clickhouse1, run `podman restart research_clickhouse_1` as
the research user, see below.

## Good to know

- Pocket ID's database (users and passkeys) is in the `pocket-id-data` podman
  volume on the host and is not backed up. Notebooks are in R2.
- The containers are only visible to the research user, so podman has to be run
  as it: `cd / && sudo -u research XDG_RUNTIME_DIR=/run/user/$(id -u research) podman ps`
- Notebook code runs on the same origin as the hub, and the hub has access to
  the research user's podman socket. Only give accounts to people you would
  trust with everything that user can access, including the R2 and ClickHouse
  credentials.
