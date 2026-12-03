# reef's shared review service (docs/Runbooks.md, "Deploying reef"). The host
# holds the reef GitHub App's key and a model credential, so only these admins
# get accounts. Their keys are in group_vars/all.
admin_usernames: [art, luis]
non_admin_usernames: []

# The reef commit to deploy. The service reviews the repositories listed in
# config/repos.toml at this commit.
reef_version: main
# Set to true only after a first `sudo reef-admin serve --once` by hand.
reef_service_enabled: false
