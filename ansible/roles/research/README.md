# research

[marimohub](https://marimohub.docs.marimo.io/) on https://research.ooni.org, with
[Pocket ID](https://pocket-id.org/) on https://id.research.ooni.org for login,
Cloudflare R2 for storage and Caddy for TLS. It all runs with podman-compose
from `/opt/research`.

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

3. Apply terraform, so that Caddy can get its certificates, then run
   `deploy-research.yml`.
4. Right away, create the admin account on https://id.research.ooni.org/signup/setup:
   until then anyone can.
5. In Pocket ID create an OIDC client with the callback URL
   `https://research.ooni.org/api/auth/callback` and allow the groups
   that should have access to it.
6. Put the client ID and secret in SSM and run `deploy-research.yml` again.

marimohub rejects users whose email is not marked as verified in Pocket ID.

## Good to know

- Pocket ID's database (users and passkeys) is in the `pocket-id-data` podman
  volume on the host and is not backed up. Notebooks are in R2.
- Notebook code runs on the same origin as the hub, and the hub has access to
  the root podman socket. Only give accounts to people you would trust with
  the host.
