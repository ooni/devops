# marimo for OONI analysts (design)

Status: **proposed, not implemented**. This document records the planned
deployment of [marimo](https://github.com/marimo-team/marimo) notebooks for
OONI analysts on a dedicated host, called "the marimo host" below. Which host
is not decided here.

Goals:

- Several analysts each have their own marimo editor.
- Every notebook can get a handle to the OONI ClickHouse data without
  credentials in the notebook.
- Analysts log in through the web, without SSH access to the host.
- marimo's built-in AI assistant uses Claude with team-wide rules and a shared
  prompt library from `ooni/ask`.

The marimo facts below were checked against marimo's source at version 0.26.1
(commit `b406e0b`, December 2026). Points marked **(unverified)** are inferences
that the Phase 0 prototype has to confirm.

## What the host needs

The plan assumes:

- **OS:** Debian, deployed like other hosts in this repo. `deploy-*.yml`
  playbooks apply the `bootstrap` role first. It sets the nftables firewall
  (SSH in, nothing else) and creates SSH accounts only for `admin_usernames`
  and `non_admin_usernames`.
- **No analyst accounts and no JupyterHub yet.** If the chosen host already
  runs JupyterHub with analyst passwords, reconsider
  [the JupyterHub alternative](#alternative-jupyterhub).
- **No ClickHouse yet.** The plan adds a local one (section 6).
- **Enough RAM and CPU** for the analysts' kernels and ClickHouse, plus
  whatever else the host runs.
- **Other services.** If the host also runs services that hold credentials,
  read [Sharing the host with other services](#sharing-the-host-with-other-services).

## What marimo can and cannot do

These limits drive the design:

- **A marimo server has no notion of users.** `marimo edit` has one shared
  token or password. Everyone who gets in is the same anonymous user with
  full edit rights (`marimo/_server/api/middleware.py`, `AuthBackend`).
- **Every notebook runs as the server's OS user.** Each `marimo edit` kernel
  is a child process of the server. Notebook code can read anything that
  account can read, including the server's environment variables and its
  config file.
- **One running copy per notebook file, per server.** A second person who opens
  the same file joins the same kernel as an "interactor". They can use UI
  elements but cannot edit cells unless they take over
  (`marimo/_server/resume_strategies.py`, `marimo/_session/consumer_policy.py`).
  There is no real-time co-editing: the `rtc` experiments were removed.
- **`create_asgi_app()` serves `marimo run` apps only.** It cannot host the
  editor, so it can't be used to build our own multi-user editor.
- **No Unix socket.** `marimo edit` listens on `--host`/`--port` only.
- **Bearer tokens work behind a proxy.** marimo checks an
  `Authorization: Bearer <token>` header on every request, including the
  websocket upgrade, and then sets its own cookie
  (`marimo/_server/api/auth.py`, `validate_auth`).
- **JupyterHub is marimo's documented multi-user route**, through
  [`marimo-jupyter-extension`](https://github.com/marimo-team/marimo-jupyter-extension)
  (`docs/guides/deploying/jupyterhub.md` in the marimo repo).
- **Settings precedence**, lowest to highest: the user config file
  (`~/.config/marimo/marimo.toml`, or `.marimo.toml` found by walking up from
  the current directory), then `[tool.marimo]` in the nearest `pyproject.toml`,
  then the notebook's own script header, then `MARIMO_<SECTION>_<KEY>`
  environment variables, then CLI `--config`. Environment variables override
  anything a user saves in the settings UI, so **environment variables set by
  the service are how an admin enforces policy**.
- **`ai.allow_provider_config = false` only hides UI controls.** No Python
  code checks it, so a user can still change provider settings through the
  server's API. Don't rely on it for security.

## Sharing the host with other services

Every analyst who can open a notebook can run arbitrary code on the marimo
host as their own Unix user. If the host also runs services that hold
credentials (API keys, GitHub App keys, deploy keys), **those services'
owners must agree before anything is deployed.**

- **What protects other services.** Their files should be owned by their own
  service users and unreadable by others, so ordinary Unix permissions keep
  analysts out.
- **What remains is local privilege escalation.** An analyst, or a notebook
  dependency, or an AI-written cell, can try a kernel or setuid exploit. If
  unprivileged user namespaces are enabled (rootless Podman needs them), the
  kernel attack surface is wider.

Ways to reduce the risk, from cheapest to strongest:

1. **Harden each marimo unit with systemd sandboxing**: `InaccessiblePaths=`
   for the other services' directories, `ProtectSystem=strict`,
   `ProtectHome=tmpfs` with `BindPaths=` for the user's own notebooks,
   `PrivateTmp=yes`, `NoNewPrivileges=yes`, and `RestrictSUIDSGID=yes`. This is
   simple with the systemd route below, and harder with JupyterHub. Apply it
   even on a host of its own.
2. **No SSH for analysts.** Create marimo-only accounts with
   `/usr/sbin/nologin`, outside `ssh_users`, so they don't get SSH logins.
3. **A VM.** Run marimo in a VM on the same server (e.g. Incus or libvirt).
   Analysts then share the hypervisor's kernel, not the other services'.
4. **A host of its own.**

Recommendation: 1 and 2 always. Choose 3 or 4 when the host also holds
credentials for other services.

## Architecture

The recommended route is **one systemd unit per analyst behind a login
proxy**. The units are where the sandboxing above is easiest to apply, and
the login proxy lets us choose how analysts log in. JupyterHub is the
alternative, mainly if the chosen host already runs one.

```
browser ─► nginx (TLS; dehydrated cert) ── auth_request ─► Authelia (local accounts + TOTP/WebAuthn)
             │  returns the username
             │  map user → port, token
             └─► 127.0.0.1:<port>  marimo@<user>.service, runs as <user>, sandboxed
                   ├─ ooni_marimo.get_clickhouse() ─► local ClickHouse (read-only, limits)
                   │                                   └─ remote tables ─► cluster (read-only user)
                   ├─ Claude (key handling: open question)
                   └─ shared rules + OONI MCP server (prompt library from ooni/ask)

later, optional: marimo run ─► read-only gallery of published notebooks
```

Alternatives considered:

- **One shared `marimo edit` server (rejected).** All users would share one
  identity, one config file and one AI key, and anyone could take over
  anyone's editor.
- **JupyterHub with marimo-jupyter-extension.** See
  [Alternative: JupyterHub](#alternative-jupyterhub).

## Decisions

| Question | Decision |
|---|---|
| Host | **Not decided here.** See [What the host needs](#what-the-host-needs). |
| Route | **Per-user systemd units behind a login proxy** (recommended). JupyterHub is the alternative. |
| Login | **Open.** Recommended: Authelia with local accounts and a required second factor. See [Login options](#4-login-options). |
| ClickHouse | A **local** instance exposing the `ooni` tables as remote tables that read from the cluster through a read-only user. How the remote tables reach the cluster depends on where the host is (see section 6). |
| Prompt library | Lives in **`ooni/ask`** (a private repository for now). |
| AI key handling | **Open.** Credentials of other services on the host are **not** shared with marimo. |

## Components

### 1. Playbook and roles

A new `ansible/deploy-marimo.yml`, imported by `deploy-tier2.yml`:

```yaml
- name: Deploy marimo
  hosts: marimo            # new inventory group holding the marimo host
  become: true
  roles:
    - role: bootstrap
    - role: nginx          # also opens 80/443 in nftables
    - role: dehydrated
    - role: marimo_clickhouse
    - role: authelia
    - role: marimo
```

- **New DNS name** for the analysts' URL (e.g. `marimo.ooni.org`). It goes in
  `tf/environments/prod/dns_records.tf`.
- **uv.** Install a pinned uv (e.g. with pipx into `/usr/local/bin`). If
  another role on the host installs uv too, move the install into a small
  shared role rather than pinning it twice.
- **Python environment.** Build a venv at `/opt/marimo` with
  `uv venv --python /usr/bin/python3`, owned by root and read-only for
  analysts. Install a pinned `marimo[sandbox,mcp]` (at least 0.23.0; earlier
  versions let anyone open the terminal websocket without logging in), plus
  `ooni_marimo`, `clickhouse-connect`, `pandas`, `polars`, `pyarrow` and
  `altair`. Because the venv is read-only, a package install from marimo's UI
  fails. Analysts who need extra packages use `marimo edit --sandbox` per
  notebook. That still needs outbound network access to PyPI.

### 2. Analyst accounts

- **The marimo role creates them**, from a `marimo_users` list in the host's
  vars. They have shell `/usr/sbin/nologin` and no SSH keys, and are not in
  `admin_usernames` or `non_admin_usernames`. The bootstrap role only lets the
  accounts in those two lists log in over SSH, so analysts never get a shell.
- **Each entry has:** the Unix login, the login name used by the proxy, and a
  port number. Ports come from an explicit `{user: port}` table, not from list
  position, so reordering the list doesn't move anyone.
- **Home directories:** `/home/<user>/notebooks`, with mode `0700` homes.

### 3. Per-user marimo units

Template unit `/etc/systemd/system/marimo@.service`:

```ini
[Unit]
Description=marimo for %i
After=network-online.target marimo-clickhouse.service

[Service]
User=%i
Slice=marimo.slice
WorkingDirectory=/home/%i/notebooks
EnvironmentFile=/etc/marimo/common.env        # MARIMO_* team settings, rules, MCP config
EnvironmentFile=/etc/marimo/users/%i.env      # MARIMO_PORT, per-user AI key
LoadCredential=token:/etc/marimo/tokens/%i    # root-only on disk; the unit gets a private copy
ExecStart=/opt/marimo/bin/marimo -q edit --headless \
    --host 127.0.0.1 --port ${MARIMO_PORT} \
    --token-password-file ${CREDENTIALS_DIRECTORY}/token \
    --allow-origins https://marimo.ooni.org \
    --session-ttl 3600 /home/%i/notebooks
MemoryMax=8G
CPUQuota=200%
Restart=on-failure

# Keep analysts away from other services and the rest of the system
InaccessiblePaths=-/etc/<other-service> -/home/<other-service>   # per host; "-" ignores missing paths
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/%i
ReadWritePaths=/srv/marimo/shared
PrivateTmp=yes
NoNewPrivileges=yes
RestrictSUIDSGID=yes
```

- **The token.** marimo can't listen on a Unix socket, and any local process
  can connect to any loopback port. With `--no-token`, another analyst, or any
  other process on the host, could open someone's editor. So each server has a random token that only
  nginx knows.
- **Firewall.** As a second layer, an nftables `output` rule can drop
  connections to the marimo port range unless they come from nginx's user or
  root. **(Unverified)** Test it in Phase 0 in case marimo makes loopback
  connections of its own.
- **`-q`** keeps the token out of the journal; marimo's startup banner would
  print it otherwise.
- **`--session-ttl`** stops idle notebooks after an hour. Without it, edit
  mode keeps abandoned kernels forever.
- **Memory.** `marimo.slice` caps the total memory of all analysts, so marimo
  can't starve ClickHouse or other services. Size it once the host's RAM and
  CPU are known.
- **`ProtectHome=tmpfs` with `BindPaths`** shows each analyst only their own
  home. **(Unverified)** Check in Phase 0 that marimo's `--sandbox` mode (uv
  caches under `~/.cache`) works inside it.

### 4. Login options

The login proxy decides which accounts people can use. Not every analyst has,
or wants to use, a GitHub or Google account. The external software below is
described from its upstream documentation, not tested here.
**(Unverified until Phase 0.)**

| Option | Accounts | Third-party account needed | Second factor | Notes |
|---|---|---|---|---|
| **Authelia** (forward auth) | Local accounts in a users file managed by Ansible | No | TOTP, WebAuthn/passkeys | nginx `auth_request` returns a `Remote-User` header. Users enrol their own second factor. Password resets need an SMTP notifier, or an admin updates the hash. |
| **Dex + oauth2-proxy** | GitHub, Google, **and** local passwords or LDAP, side by side | Optional | Only through upstream providers | Dex is an OIDC broker: the login page offers each "connector". Local passwords are static hashes in Dex's config (`staticPasswords`), set by Ansible. Users can't change their own. |
| **oauth2-proxy + GitHub or Google** | GitHub org/team members | Yes | The provider's | Simplest if everyone has one; excludes anyone who doesn't. |
| **nginx PAM** (`libnginx-mod-http-auth-pam`) | Unix passwords on the host | No | None | HTTP Basic auth. Analysts need passwords on the host; with no shell to run `passwd`, an admin sets them. No login page, no logout. |
| **Client certificates** (nginx `ssl_verify_client`) | Whoever holds a cert we issued | No | The cert is the factor | Username from the cert's subject. We have to issue, install and revoke certs on every device. |

Recommendation: **Authelia with local accounts and a required TOTP or
WebAuthn second factor.** It needs no outside account. Its users file can be
generated from `marimo_users`, with password hashes in SSM. Choose Dex instead
if some analysts prefer GitHub or Google and others need local accounts.

### 5. nginx

The vhost is shown here for Authelia, following its documented nginx setup **(unverified)**. With oauth2-proxy, only the auth paths
and the name of the username header change.

```nginx
map $marimo_user $marimo_port  { include /etc/nginx/marimo-ports.map;  default ""; }
map $marimo_user $marimo_token { include /etc/nginx/marimo-tokens.map; default ""; }  # 0640 root:www-data

location /internal/authelia/authz {
    internal;
    proxy_pass http://127.0.0.1:9091/api/authz/auth-request;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URL $scheme://$http_host$request_uri;
    proxy_pass_request_body off;
}

location / {
    auth_request /internal/authelia/authz;
    auth_request_set $marimo_user $upstream_http_remote_user;
    auth_request_set $redirection_url $upstream_http_location;
    error_page 401 =302 $redirection_url;
    if ($marimo_port = "") { return 403; }

    proxy_pass http://127.0.0.1:$marimo_port;
    proxy_set_header Authorization "Bearer $marimo_token";
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_read_timeout 600;
}
```

- **One URL for everyone.** Each user reaches their own server at
  `https://marimo.ooni.org/`, so no per-user paths or `--base-url` are needed.
- **Unknown users get a 403**, including anyone who logs in to Authelia but
  isn't in the maps.
- **Authelia's portal** needs its own subdomain (e.g. `auth.ooni.org`) or
  path, and its own TLS certificate from dehydrated.

### 6. Local ClickHouse

A local ClickHouse gives `clickhouse_connect` a
localhost HTTP endpoint and puts query limits under our control:

- **What to install:** ClickHouse from its apt repository, pinned to the
  cluster's version (`clickhouse_version` in `group_vars/clickhouse`). It
  listens on `127.0.0.1` only.
- **Not a cluster member.** It is a standalone server, not in the
  `[clickhouse]` group (no Keeper, no replicas), so a new role,
  `marimo_clickhouse`, is simpler than reusing `oonidata_clickhouse`.
- **Remote tables.** The `ooni` database holds remote tables reading from the
  cluster as a read-only cluster user, e.g. the existing `notebook` user
  (SELECT on `ooni`; password in SSM). Define them in Ansible, so the host
  can be rebuilt.
- **Limits.** A local `marimo` user (or the `default` profile) with
  `readonly=2`, `max_execution_time`, `max_memory_usage`, `max_result_rows`,
  **settings constraints** (`max` values), and a real quota. marimo has no
  query timeout or read-only mode, and `runtime.sql_default_limit` trims rows
  only after the full result has been fetched. `readonly=2` lets clients
  change settings, so without constraints a user can raise their own limits.
- **Memory.** Set `max_server_memory_usage` to an absolute value, not the
  cluster's `0.9` ratio of RAM, because ClickHouse shares the host with the
  analysts' kernels.

How the remote tables reach the cluster depends on where the host is. None of
the ClickHouse paths in this repo use TLS today:

| Path | Firewall change | Transport |
|---|---|---|
| Direct to `data1-3` | Add the host to `nftables_clickhouse_allow` in `group_vars/clickhouse` | Native protocol, cleartext; over the internet unless the host is in the cluster's network |
| Through `clickhouseproxy.prod.ooni.io:9000` | None (the proxy accepts any address) | Native protocol, cleartext, as the AWS services already do |
| Over WireGuard between the host and the cluster | A tunnel port on each side | Encrypted |
| `remoteSecure()` to a TLS port on the cluster | Add the host to the allowlist | Encrypted; needs a TLS port and certificates set up on the cluster first |

Recommendation: if the host is outside the cluster's provider network, use the
allowlist plus a WireGuard tunnel, or TLS on the cluster if that is wanted
anyway. The cluster user's password and the query results otherwise cross the
internet in clear.

### 7. Shared database handle: `ooni_marimo`

marimo has no way to declare a database connection centrally. It finds an
engine only when a cell assigns a supported client object to a top-level
variable. We ship a small package in `/opt/marimo`:

```python
# in a notebook
from ooni_marimo import get_clickhouse
ch = get_clickhouse()      # appears in the SQL-cell engine dropdown and the Data Sources panel
```

- **Client.** `get_clickhouse()` returns a `clickhouse_connect` client for
  `localhost:8123`, as the local `marimo` user. `clickhouse_connect` is the
  only ClickHouse client with full marimo support, including schema browsing.
  `clickhouse-driver` would only work as a generic DB-API connection, without
  the schema browser.
- **Credentials.** The local user's password, if any, comes from
  `/etc/marimo/common.env`. Every analyst can read it, which is fine for a
  read-only, limited, localhost-only account.
- **Attribution.** It sets `log_comment` to the Unix username, so
  `system.query_log` shows who ran each query. Users can override
  `log_comment`, so it attributes queries but doesn't enforce anything.
- **SQL output format.** Set `MARIMO_RUNTIME_DEFAULT_SQL_OUTPUT=polars`.
  ClickHouse queries fail with the `native` output format in 0.26.1
  (`marimo/_sql/engines/clickhouse.py`).
- **pandas is required.** Without it, marimo's ClickHouse schema browser stays
  empty and shows no error.
- **Schema discovery.** Set `[tool.marimo.datasources]` discovery for tables
  and columns to suit the size of the `ooni` schema. By default only database
  names are listed and the rest loads when expanded.

### 8. Notebook storage

- **Personal notebooks** live in `/home/<user>/notebooks`.
- **Team notebooks** live in a git checkout at `/srv/marimo/shared`, owned by
  a shared group with setgid. Each user has their own server, so two users
  can open the same file in two separate kernels, and **the last save wins**.
  Work on copies and merge through git; don't edit shared files in place.
- **Add `__marimo__/` to `.gitignore`.** marimo saves cell outputs to
  `__marimo__/session/*.json` next to each notebook, and those outputs can
  include query results or anything a cell printed.
- **Keep `mo.persistent_cache` per user.** The default puts it under
  `__marimo__/cache` next to the notebook. Cache entries are pickles, and
  loading a pickle runs code, so a cache directory writable by others lets one
  user run code as another. Also, cached query results don't refresh when the
  ClickHouse data changes.
- **Don't type passwords into "Add Database Connection".** The form writes the
  password into the notebook's `.py` file as a literal.
- **Backups.** Check whether the host backs up user data. Decide whether
  `/home/<user>/notebooks` needs them, or whether pushing to git is the
  backup.

### 9. AI assistant, shared rules and prompt library

**Team settings** go in `/etc/marimo/common.env`, which every unit reads:

| Variable | Value | Why |
|---|---|---|
| `MARIMO_AI_MODE` | `agent` | The assistant proposes cell edits; the user accepts them |
| `MARIMO_AI_RULES` | contents of the rules file from `ooni/ask` | Team-wide instructions |
| `MARIMO_MCP_MCPSERVERS` | JSON pointing at the OONI MCP server | Shared prompt library and tools |
| `MARIMO_AI_MODELS_CHAT_MODEL` | e.g. `anthropic/claude-sonnet-5-5` | One default model for everyone |
| `MARIMO_SKIP_UPDATE_CHECK` | `1` | No calls home from the server |

**Shared rules.** marimo has exactly one custom-instructions setting,
`ai.rules`, which is a single string. Rules go into chat and cell-edit
prompts, not autocomplete. Two ways to share them:

- `MARIMO_AI_RULES`, filled by Ansible from a rules file in `ooni/ask`. It
  applies everywhere, but it **replaces** a user's own rules rather than adding
  to them.
- `[tool.marimo.ai] rules` in `/srv/marimo/shared/pyproject.toml`. It applies
  only to notebooks under that directory, and users can keep personal rules
  elsewhere.

**Prompt library.** marimo's chat has no saved prompts or slash commands.
Its MCP client uses only MCP *tools*; it ignores MCP prompts and resources
(`marimo/_server/ai/mcp/client.py`). The library is therefore served by a
small HTTP MCP server built from `ooni/ask`, running on the host as its own
unprivileged user and listening on localhost. Candidate tools:

- `list_prompts`, `get_prompt(name)`: the shared prompt library
- `ooni_schema`: tables and columns with OONI's own explanations of what they
  mean
- `vetted_query(name, params)`: known-good queries

It is registered for everyone with `MARIMO_MCP_MCPSERVERS`, which takes JSON
with a `url` and optional `headers`. marimo's docs say custom MCP servers are
"not yet available", but the 0.26.1 config schema, transport and tests
support them. Limits to keep in mind:

- MCP tools are offered in `ask` and `agent` modes, **not** in `code_mode`.
- MCP headers are static, so the MCP server can't tell users apart.
- The same `ooni/ask` content can double as `CLAUDE.md` or skills for
  analysts who use Claude Code with `marimo pair`.

`ooni/ask` is private, so deploying it needs a read-only deploy key, stored
in SSM like the repo's other secrets.

**Assistant mode.** `agent` is the default. `code_mode` lets the model run
arbitrary Python in the kernel. With one sandboxed server per user that only
reaches what the user could already reach, so it can be allowed, but the
prompt library isn't available in that mode. **Do not** enable the deprecated
external-agent (ACP) panel (`experimental.external_agents`): it expects a
websocket bridge on a fixed port with no authentication.

### 10. Published notebooks (later, optional)

`marimo run /srv/marimo/published` serves read-only apps behind the same
login. Run mode has no edit rights, and the source is hidden unless
`--include-code` is passed. Don't use `--watch` on a directory users can write
to: it would run any notebook dropped there.

## Alternative: JupyterHub

JupyterHub with `marimo-jupyter-extension` is the better fit if the chosen
host already runs JupyterHub and analysts already have passwords there:

- **Install.** Add `marimo-jupyter-extension` to an existing hub, or install
  JupyterHub fresh in a uv venv.
- **Login and limits.** Use SystemdSpawner for per-user limits, with
  `oauthenticator` or a PAM login.
- **Hardening.** SystemdSpawner can set extra unit properties
  **(unverified)**, so the sandboxing above could be applied there too.

| | systemd + login proxy | JupyterHub |
|---|---|---|
| Login | Whatever the proxy supports (Authelia, Dex, …) | PAM (admins set passwords) or `oauthenticator` |
| Servers | Always running, one per listed user | Started on demand, can be stopped when idle |
| Adding a user | Ansible run: account, unit, port, token, map entry, login | Account plus allowed-users entry |
| Resource limits and sandboxing | Written directly in the unit | Through SystemdSpawner settings |
| What we maintain | Port and token tables, nginx maps, login proxy | One Python hub with its proxy, plus the extension |
| Jupyter alongside | No, marimo only | Yes, both in the same hub |
| Admin UI | `systemctl` and the journal | Hub admin page |

An idle marimo server is a single Python process; kernels only start when a
notebook is opened.

## Open questions

### Which host

A host of its own, a VM, or a host shared with other services (whose owners
then have to agree; see
[Sharing the host with other services](#sharing-the-host-with-other-services))?

### AI key handling (undecided)

Any key placed in a marimo server's environment or config can be read by
every notebook that server runs. Don't reuse credentials that belong to
other services on the host. The options:

1. **One shared Anthropic key** in `common.env`. This is the simplest. Every
   analyst can read and copy the key, there is no per-user cost tracking, and
   you can't revoke one person.
2. **Proxy with a key per user** (e.g. LiteLLM on the host, on localhost). The proxy
   holds the real key, and each user gets their own key for it, in their
   `/etc/marimo/users/<user>.env`. This gives per-user budgets, usage logs and
   revocation, at the cost of one more service to run. marimo's
   `[ai.anthropic]` takes only `api_key`, not a base URL, so the options are:
   - set `ANTHROPIC_BASE_URL` to the proxy, which should keep marimo's native
     Anthropic provider and prompt caching **(unverified)**, or
   - configure the proxy as an OpenAI-compatible
     `[ai.custom_providers.<name>]`. This is known to work but loses Anthropic
     prompt caching.
3. **Users bring their own key.** There's nothing to run, but it is uneven
   and difficult to govern.

### Other open questions

- **ClickHouse transport.** How should the remote tables reach the cluster
  (see the table in section 6)?
- **Host resources.** How much RAM and CPU? ClickHouse, the analysts' kernels
  and anything else on the host share it.
- **Names.** Which DNS names for marimo and the login portal?
- **Monitoring.** Add the host to Prometheus (node exporter, plus Authelia's and
  ClickHouse's metrics) as part of this work?

## Implementation phases

0. **Choose the host**, and if it is shared, agree with the other services'
   owners.
1. **Prototype in a nested podman container**, like the ooniapi_gateway
   end-to-end test, on the chosen host's Debian release. Cover:
   - the template unit and its sandboxing, including `--sandbox` inside
     `ProtectHome=tmpfs`;
   - Authelia with nginx `auth_request` and Bearer-token injection over
     websockets;
   - the nftables output rule;
   - a local ClickHouse with remote tables;
   - `ooni_marimo`;
   - `ANTHROPIC_BASE_URL`;
   - custom MCP servers from `MARIMO_MCP_MCPSERVERS`.
2. **Deploy the core:** marimo with Authelia, the local ClickHouse with limits,
   `ooni_marimo` and the shared workspace.
3. **AI**, once key handling is decided: keys, the rules file, default model.
4. **OONI MCP server** from `ooni/ask`.
5. **Optional `marimo run` gallery.**
