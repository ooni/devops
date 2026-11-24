# Local variable definitions
locals {
  environment = "prod"
  name        = "oonidevops-${local.environment}"

  dns_zone_ooni_nu = "Z05790852M4U3UIVKYQ2N" # prod.ooni.nu hosted zone
  dns_zone_ooni_io = "Z04499311AMTU66QF54HY" # prod.ooni.io hosted zone

  dns_root_zone_ooni_org = "Z0902716K7OR8NEDGPCF"  # ooni.org hosted zone
  dns_root_zone_ooni_io  = "Z03735033JOHK3ID0YPTW" # ooni.io hosted zone
  dns_root_zone_ooni_nu  = "Z0562931LCY2YTJ8MEJ4"  # ooni.nu hosted zone


  ooni_main_org_id = "082866812839" # account ID for the admin@openobservatory.org account
  ooni_prod_org_id = "471112720364" # account ID for the admin+prod@ooni.org account

  tags = {
    Name        = local.name
    Environment = local.environment
    Repository  = "https://github.com/ooni/devops"
  }

  # Private IPs of fastpath hosts currently active.
  fastpath_hosts = [
    module.ooni_fastpath.aws_instance_private_ip,
    module.ooni_fastpath2.aws_instance_private_ip,
  ]
}

## AWS Setup

provider "aws" {
  profile = "oonidevops_user_prod"
  region  = var.aws_region

  # You will have to setup your own credentials in ~/.aws/credentials like this:
  #
  # [oonidevops_user]
  # aws_access_key_id = YYYY
  # aws_secret_access_key = ZZZ
  # [oonidevops_user_dev]
  # role_arn = arn:aws:iam::905418398257:role/oonidevops
  # source_profile = oonidevops_user
  # [oonidevops_user_prod]
  # role_arn = arn:aws:iam::471112720364:role/oonidevops
  # source_profile = oonidevops_user
}

data "aws_availability_zones" "available" {}
#
# Manually managed with the AWS console
data "aws_ssm_parameter" "anonc_secret_key" {
  name = "/oonidevops/secrets/zkp/secret_key"
}

data "aws_secretsmanager_secret" "do_token" {
  name = "oonidevops/digitalocean_access_token"
}

data "aws_secretsmanager_secret_version" "do_token_version" {
  secret_id = data.aws_secretsmanager_secret.do_token.id
}

provider "digitalocean" {
  token = data.aws_secretsmanager_secret_version.do_token_version.secret_string
}

### !!! IMPORTANT !!!
# The first time you run terraform for a new environment you have to setup the
# required roles in AWS.
# This is a one time operation.
# Follow these steps:
# 1. go into the AWS console for the root user and create an access key for it
# 2. place the root access key and secret inside of ~/.aws/credentials under the
#    profile "oonidevops_root".
# 3. Comment out the provider line for profile "oonidevops_user" and uncomment
#    the "oonidevops_root" provider line.
# 4. Run terraform apply, ideally with everything else in this module commented
#    out. The admin_iam_roles module will create the IAM role for oonidevops_user and
#    grant assume_role permission to the user account which is connected to the
#    main oonidevops account.
#    TODO(art): maybe it's cleaner to have this all be a separate environment
# 5. Login to the root account and delete the access key for the root user!
# 6. Switch the commented lines around and edit the assume_role line to include
#    the newly created role_arn.
#
# Once this is done, new accounts can be added/removed by just adding their arn
# to the authorized accounts below.

#provider "aws" {
#  profile = "oonidevops_root"
#  region  = var.aws_region
#}

module "adm_iam_roles" {
  source = "../../modules/adm_iam_roles"

  authorized_accounts = [
    "arn:aws:iam::${local.ooni_main_org_id}:user/art",
    "arn:aws:iam::${local.ooni_main_org_id}:user/luis",
    "arn:aws:iam::${local.ooni_main_org_id}:user/aaron",
    "arn:aws:iam::${local.ooni_main_org_id}:user/mehul"
  ]
}

# You cannot create a new backend by simply defining this and then
# immediately proceeding to "terraform apply". The S3 backend must
# be bootstrapped according to the simple yet essential procedure in
# https://github.com/cloudposse/terraform-aws-tfstate-backend#usage
module "terraform_state_backend" {
  source     = "cloudposse/tfstate-backend/aws"
  version    = "1.4.0"
  namespace  = "oonidevops"
  stage      = local.environment
  name       = "terraform"
  attributes = ["state"]

  # Comment this out on first start
  # terraform_backend_config_file_path = "."
  terraform_backend_config_file_name = "backend.tf"
  force_destroy                      = false
  depends_on                         = [module.adm_iam_roles]
}

## Ansible inventory

module "ansible_inventory" {
  source = "../../modules/ansible_inventory"

  server_groups = {
    ## "all" has special meaning and is reserved
    "mygroup" = []
  }

  environment = local.environment
}

module "network" {
  source = "../../modules/network"

  az_count            = var.az_count
  vpc_main_cidr_block = "10.0.0.0/16"
  tags = merge(
    local.tags,
    { Name = "ooni-main-vpc" }
  )

  aws_availability_zones_available = data.aws_availability_zones.available

  enable_codesign_network = true

  depends_on = [module.adm_iam_roles]
}


## OONI Modules

module "oonidevops_github_user" {
  source = "../../modules/oonidevops_github_user"

  tags = local.tags
}


### OONI Tier0 PostgreSQL Instance

module "oonipg" {
  source = "../../modules/postgresql"

  name       = "ooni-tier0-postgres"
  aws_region = var.aws_region
  vpc_id     = module.network.vpc_id
  subnet_ids = module.network.vpc_subnet_public[*].id

  # By default, max_connections is computed as:
  # LEAST({DBInstanceClassMemory/9531392}, 5000)
  # see https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_Limits.html
  # With 1GiB of ram you get ~112 connections:
  # 1074000000 / 9531392 = 112.68
  db_instance_class        = "db.t3.medium" # 4GiB => ~448 connections
  db_storage_type          = "gp3"
  db_allocated_storage     = "50"
  db_engine_version        = "16.13"
  db_max_allocated_storage = null

  # TODO: fix this to further restrict to only our subnets
  # In order to do this we need to change the launch template of the ECS service
  # to deploy them specifically inside of the two allocated subnets as opposed
  # to picking a random IP in side of the full /8
  allow_cidr_blocks = [
    "10.0.0.0/8",
    # airflow host
    "142.132.254.225/32",
    # ams-ps
    "37.218.245.90/32",
    # Jumphost
    "${module.ooni_jumphost.aws_instance_private_ip}/32",
    "${module.ooni_jumphost.aws_instance_public_ip}/32",
  ]
  allow_security_groups = [module.ooni_jumphost.ec2_sg_id]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-postgres" }
  )

  depends_on = [module.adm_iam_roles]
}

resource "aws_route53_record" "postgres_dns" {
  zone_id = local.dns_zone_ooni_nu
  name    = "postgres.${local.environment}.ooni.nu"
  type    = "CNAME"
  ttl     = "300"
  records = [module.oonipg.pg_address]
}

## OONI Services

module "ooniapi_user" {
  source = "../../modules/ooniapi_user"

  email_address = "admin@ooni.org"
  tags          = local.tags
}


# GitHub Actions OIDC identity provider. 
# It lets ooni/* GitHub workflows assume IAM roles via OIDC with no
# long-lived access keys.
resource "aws_iam_openid_connect_provider" "github_actions" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]

  tags = local.tags
}

### Configuration common to all services

data "aws_ssm_parameter" "jwt_secret" {
  name = "/oonidevops/secrets/ooni_services/jwt_secret"
}

data "aws_ssm_parameter" "jwt_secret_legacy" {
  name = "/oonidevops/secrets/ooni_services/jwt_secret_legacy"
}

data "aws_ssm_parameter" "oonipg_url" {
  name = "/oonidevops/secrets/ooni-tier0-postgres/postgresql_write_url"
}

data "aws_ssm_parameter" "clickhouse_write_url" {
  name = "/oonidevops/secrets/clickhouse_write_url"
}

data "aws_ssm_parameter" "clickhouse_oonimeasurements_url" {
  name = "/oonidevops/secrets/clickhouse_oonimeasurements_url"
}

data "aws_ssm_parameter" "clickhouse_oonimeasurements_test_url" {
  name = "/oonidevops/secrets/clickhouse_oonimeasurements_test_url"
}

data "aws_ssm_parameter" "clickhouse_ooniprobe_url" {
  name = "/oonidevops/secrets/clickhouse_ooniprobe_url"
}

data "aws_ssm_parameter" "clickhouse_oonirun_url" {
  name = "/oonidevops/secrets/clickhouse_oonirun_url"
}

data "aws_ssm_parameter" "account_id_hashing_key" {
  name = "/oonidevops/secrets/ooni_services/account_id_hashing_key"
}

# Manually managed with the AWS console
data "aws_ssm_parameter" "prometheus_metrics_password" {
  name = "/oonidevops/ooni_services/prometheus_metrics_password"
}

resource "aws_secretsmanager_secret" "oonipg_url" {
  name = "oonidevops/ooni-tier0-postgres/postgresql_url"
  tags = local.tags
}

data "aws_secretsmanager_secret_version" "pg_login" {
  secret_id = module.oonipg.secrets_manager_pg_login_id
}

resource "aws_secretsmanager_secret_version" "oonipg_url" {
  secret_id = aws_secretsmanager_secret.oonipg_url.id
  secret_string = format("postgresql://%s:%s@%s/%s",
    jsondecode(data.aws_secretsmanager_secret_version.pg_login.secret_string)["username"],
    jsondecode(data.aws_secretsmanager_secret_version.pg_login.secret_string)["password"],
    module.oonipg.pg_endpoint,
    module.oonipg.pg_db_name
  )
}

# Left out of prod until a prod service moves to deploy_mode "blue_green"
# or "both": applying them would copy prod's credentials into new Secrets
# Manager secrets that nothing reads yet. Uncomment together with the
# matching block in that service's deployer below.
#
### Blue/green deploy secrets (Docker + systemd on dedicated Hetzner hosts)
#
# These mirror the values already passed as `task_secrets` to the ECS task
# definitions above, but consolidated into one JSON blob per service so the
# "blue_green" deploy_mode CodeBuild job can fetch them in a single
# secretsmanager:GetSecretValue call and write each key into the target
# slot's env file. Values are pulled from the same underlying data sources
# used by the ECS `task_secrets` maps, so both deploy paths stay in sync
# automatically.
#
# data "aws_secretsmanager_secret_version" "ooniapi_user_access_key_id" {
#   secret_id = module.ooniapi_user.aws_access_key_id_arn
# }
#
# data "aws_secretsmanager_secret_version" "ooniapi_user_secret_access_key" {
#   secret_id = module.ooniapi_user.aws_secret_access_key_arn
# }
#
# locals {
#   ooniapi_deploy_service_secrets = {
#     reverseproxy = {
#       PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.value
#     }
#     ooniprobe = {
#       POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.value
#       JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.value
#       PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.value
#       CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_write_url.value
#       ANONC_SECRET_KEY            = data.aws_ssm_parameter.anonc_secret_key.value
#     }
#     oonirun = {
#       POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.value
#       JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.value
#       PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.value
#       CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_oonirun_url.value
#     }
#     oonifindings = {
#       POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.value
#       JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.value
#       PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.value
#     }
#     ooniauth = {
#       JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.value
#       PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.value
#       ACCOUNT_ID_HASHING_KEY      = data.aws_ssm_parameter.account_id_hashing_key.value
#       AWS_SECRET_ACCESS_KEY       = data.aws_secretsmanager_secret_version.ooniapi_user_secret_access_key.secret_string
#       AWS_ACCESS_KEY_ID           = data.aws_secretsmanager_secret_version.ooniapi_user_access_key_id.secret_string
#     }
#     oonimeasurements = {
#       JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.value
#       PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.value
#       CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_oonimeasurements_url.value
#       ACCOUNT_ID_HASHING_KEY      = data.aws_ssm_parameter.account_id_hashing_key.value
#     }
#   }
# }
#
# resource "aws_secretsmanager_secret" "ooniapi_deploy_service_secrets" {
#   for_each = local.ooniapi_deploy_service_secrets
#
#   name = "oonidevops/ooniapi/${each.key}/service_secrets"
#   tags = local.tags
# }
#
# resource "aws_secretsmanager_secret_version" "ooniapi_deploy_service_secrets" {
#   for_each = local.ooniapi_deploy_service_secrets
#
#   secret_id     = aws_secretsmanager_secret.ooniapi_deploy_service_secrets[each.key].id
#   secret_string = jsonencode(each.value)
# }
#
# Shared by every service's blue/green deploy job. The private key itself is
# generated and rotated by Ansible (roles/ooniapi_gateway,
# files/ensure_deploy_key.py), which also puts its public half in SSM;
# Terraform only owns the secret container, not its value.
# resource "aws_secretsmanager_secret" "ooniapi_deploy_ssh_key" {
#   name = "oonidevops/ooniapi/deploy_ssh_key"
#   tags = local.tags
# }

# resource "aws_secretsmanager_secret_version" "ooniapi_deploy_ssh_key" {
#   secret_id     = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.id
#   secret_string = "REPLACE_ME: populate out-of-band with the \"deploy\" user's SSH private key"
#
#   lifecycle {
#     ignore_changes = [secret_string]
#   }
# }

module "geoip_bucket" {
  source = "../../modules/s3_bucket"

  bucket_name         = "ooni-geoip-${var.aws_region}-private-${local.environment}"
  public_read         = false
  create_iam_user     = true
  versioning_enabled  = false
  object_lock_enabled = false
}

module "builds_bucket" {
  source = "../../modules/s3_bucket"

  bucket_name         = "software-update-builds"
  public_read         = true
  create_iam_user     = true
  versioning_enabled  = true
  object_lock_enabled = false
}

resource "random_id" "artifact_id" {
  byte_length = 4
}

data "aws_s3_bucket" "ooniprobe_failed_reports_2026_04_10" {
  bucket = "ooniprobe-failed-reports-eu-central-1-1d24426a"
}

resource "aws_s3_bucket" "ooniprobe_failed_reports" {
  bucket = "ooniprobe-failed-reports-${var.aws_region}-${random_id.artifact_id.hex}"
}

resource "aws_s3_bucket" "ooniapi_codepipeline_bucket" {
  bucket = "codepipeline-ooniapi-${var.aws_region}-${random_id.artifact_id.hex}"
}

resource "aws_s3_bucket" "oonith_codepipeline_bucket" {
  bucket = "codepipeline-oonith-${var.aws_region}-${random_id.artifact_id.hex}"
}

resource "aws_s3_bucket" "ooni_private_config_bucket" {
  bucket = "ooni-config-${var.aws_region}-${random_id.artifact_id.hex}"
}

resource "aws_iam_role" "ooni_private_config_bucket_oidc_role" {
  name = "ooni-private-config-bucket-oidc-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Federated = aws_iam_openid_connect_provider.github_actions.arn }
        Action    = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          }
          StringLike = {
            "token.actions.githubusercontent.com:sub" = [
              "repo:ooni/probe-cli:ref:refs/tags/v*",
              "repo:ooni/probe-cli:ref:refs/heads/fullbuild",
              "repo:ooni/probe-cli:ref:refs/heads/master",
            ]
          }
        }
      }
    ]
  })

  tags = local.tags
}

resource "aws_iam_role_policy" "ooni_private_config_experiments_write" {
  name = "ooni-private-config-bucket-role-policy"
  role = aws_iam_role.ooni_private_config_bucket_oidc_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ListSchemasPrefix"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.ooni_private_config_bucket.arn
        Condition = {
          StringLike = { "s3:prefix" = ["experiments/*"] }
        }
      },
      {
        Sid      = "WriteSchemaObjects"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:DeleteObject"]
        Resource = "${aws_s3_bucket.ooni_private_config_bucket.arn}/experiments/*"
      }
    ]
  })
}


resource "aws_s3_bucket" "anoncred_manifests" {
  bucket              = "ooni-anoncreds-manifests-${var.aws_region}"
  object_lock_enabled = true
  versioning {
    enabled = true
  }
}

resource "aws_s3_bucket_versioning" "anoncred_manifests_version" {
  bucket = aws_s3_bucket.anoncred_manifests.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_policy" "anonc_manifests_policy" {
  bucket = aws_s3_bucket.anoncred_manifests.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicList"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:ListBucket"
        Resource  = aws_s3_bucket.anoncred_manifests.arn
      },
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.anoncred_manifests.arn}/*"
      }
    ]
  })
}

resource "aws_s3_bucket_ownership_controls" "anonc_manifests" {
  bucket = aws_s3_bucket.anoncred_manifests.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_public_access_block" "anonc_manifests" {
  bucket = aws_s3_bucket.anoncred_manifests.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_acl" "anonc_manifests" {
  depends_on = [
    aws_s3_bucket_ownership_controls.anonc_manifests,
    aws_s3_bucket_public_access_block.anonc_manifests,
  ]

  bucket = aws_s3_bucket.anoncred_manifests.id
  acl    = "public-read"
}

# Anonymous credentials manifest.
#
# Stored here to be publicly available, verifiable, and version controlled
resource "aws_s3_object" "manifest" {
  bucket = aws_s3_bucket.anoncred_manifests.id
  key    = "manifest.json"
  content = jsonencode({
    nym_scope = "ooni.org/{probe_cc}/{probe_asn}"
    submission_policy = {
      "*/*" = "*"
    }
    public_parameters = "ASAAAAAAAAAAQuyVwuNRQJrFaYWNoTRktq7raodC5dwqXFBNlB5yPxoBIAAAAAAAAACySi3MEUQH886Jymv1Ft8ic+1w2gmmKmr6Kmse0C+mWwMAAAAAAAAAIAAAAAAAAAAW614MmIZZmvRrwG9vvEO5znoEkG413cUSDwVc/cstaCAAAAAAAAAAfo7B0TYG+ytQ5cEs6vENzPPkXOHNuLE+uVaC5upvgFMgAAAAAAAAAMhi0YHpOV60CphCTxCo0BO95oOdpz3VwOPcp4DNuOkN"
  })
}

data "aws_secretsmanager_secret_version" "deploy_key" {
  secret_id  = module.adm_iam_roles.oonidevops_deploy_key_arn
  depends_on = [module.adm_iam_roles]
}

# The aws_codestarconnections_connection resource is created in the state
# PENDING. Authentication with the connection provider must be completed in the
# AWS Console.
# See: https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/codestarconnections_connection
resource "aws_codestarconnections_connection" "oonidevops" {
  name          = "ooniapi"
  provider_type = "GitHub"

  depends_on = [module.adm_iam_roles]
}

moved {
  from = aws_codestarconnections_connection.ooniapi
  to   = aws_codestarconnections_connection.oonidevops
}

### OONI Tier0 Backend Proxy

module "ooni_test_helpers_wc" {
  source = "../../modules/ooni_th_binary_droplet"

  stage             = local.environment
  instance_location = "fra1"
  name              = "ooniwcth${count.index}-fra1"
  hostname          = "wcth${count.index}.fra1"

  ssh_keys = [digitalocean_ssh_key.oonidevops.fingerprint]

  dns_zone_ooni_io = local.dns_zone_ooni_io
  count            = 3
}

resource "aws_route53_record" "ooni_wc_th" {
  zone_id = local.dns_root_zone_ooni_org
  name    = "wcth${count.index}.fra1.ooni.org"
  type    = "A"
  ttl     = 60

  count   = 3
  records = [module.ooni_test_helpers_wc[count.index].droplet_ipv4_address]
}

module "ooniapi_reverseproxy_deployer" {
  source = "../../modules/ooniapi_service_deployer"

  # "blue_green" deploys this service with Podman Quadlet blue/green to the
  # dedicated Hetzner hosts instead of ECS; "both" deploys to ECS, then to
  # the hosts, so the ALB stays current until DNS moves.
  deploy_mode = "ecs"

  service_name            = "reverseproxy"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  trigger_paths           = ["ooniapi/services/reverseproxy/**"]
  buildspec_path          = "ooniapi/services/reverseproxy/buildspec.yml"
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket

  ecs_service_name = module.ooniapi_reverseproxy.ecs_service_name
  ecs_cluster_name = module.ooniapi_cluster.cluster_name

  # Pre-wired for the future flip to deploy_mode = "blue_green" or "both";
  # commented out with the blue/green deploy secrets above
  # env_vars = {
  #   TARGET_URL = "https://backend-fsn.ooni.org/"
  # }
  # secrets                   = keys(local.ooniapi_deploy_service_secrets.reverseproxy)
  # service_secrets_arn       = aws_secretsmanager_secret.ooniapi_deploy_service_secrets["reverseproxy"].arn
  # deploy_ssh_key_secret_arn = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.arn
}

module "ooniapi_reverseproxy" {
  source = "../../modules/ooniapi_service"

  task_memory = 128

  # First run should be set on first run to bootstrap the task definition
  # first_run = true

  vpc_id = module.network.vpc_id

  service_name             = "reverseproxy"
  default_docker_image_url = "ooni/api-reverseproxy:latest"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id

  service_desired_count = 2

  task_secrets = {
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
  }

  task_environment = {
    TARGET_URL = "https://backend-fsn.ooni.org/"
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-reverseproxy" }
  )
}

data "dns_a_record_set" "monitoring_host" {
  host = "monitoring.ooni.org"
}

module "ooni_clickhouse_proxy" {
  source = "../../modules/ec2"

  stage = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "t3a.nano"

  name = "oonickprx"
  ingress_rules = [{
    from_port   = 22,
    to_port     = 22,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port   = 80,
    to_port     = 80,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port = 9000,
    to_port   = 9002, // for several clickhouse instances
    protocol  = "tcp",
    cidr_blocks = concat(
      module.network.vpc_subnet_public[*].cidr_block,
      module.network.vpc_subnet_private[*].cidr_block,
      ["${module.ooni_fastpath.aws_instance_private_ip}/32",
      "${module.ooni_fastpath.aws_instance_public_ip}/32"],
      ["${module.ooni_fastpath2.aws_instance_private_ip}/32",
      "${module.ooni_fastpath2.aws_instance_public_ip}/32"],
      ["${module.ooni_reuploader_fastpath.aws_instance_private_ip}/32",
      "${module.ooni_reuploader_fastpath.aws_instance_public_ip}/32"],
      ["${module.ooniapi_testlists.aws_instance_private_ip}/32",
      "${module.ooniapi_testlists.aws_instance_public_ip}/32"],
    ),
    }, {
    // For the prometheus proxy:
    from_port   = 9200,
    to_port     = 9200,
    protocol    = "tcp"
    cidr_blocks = [for ip in flatten(data.dns_a_record_set.monitoring_host.*.addrs) : "${tostring(ip)}/32"]
    }, {
    from_port   = 9100,
    to_port     = 9100,
    protocol    = "tcp"
    cidr_blocks = ["${module.ooni_monitoring_proxy.aws_instance_private_ip}/32"]
  }]

  egress_rules = [{
    from_port   = 0,
    to_port     = 0,
    protocol    = "-1",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port        = 0,
    to_port          = 0,
    protocol         = "-1",
    ipv6_cidr_blocks = ["::/0"]
  }]

  sg_prefix = "oockprx"
  tg_prefix = "ckpr"

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-clickhouseproxy" }
  )
}

resource "aws_route53_record" "clickhouse_proxy_alias" {
  zone_id = local.dns_zone_ooni_io
  name    = "clickhouseproxy.${local.environment}.ooni.io"
  type    = "CNAME"
  ttl     = 300

  records = [
    module.ooni_clickhouse_proxy.aws_instance_public_dns
  ]
}

#### Monitoring Proxy

# IAM role for the cloudwatch exporter.
# https://github.com/prometheus-community/yet-another-cloudwatch-exporter#authentication
resource "aws_iam_role" "monitoring_proxy_yace" {
  name = "monitoring-proxy-yace"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = "ec2.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = merge(local.tags, { Name = "monitoring-proxy-yace" })
}

resource "aws_iam_role_policy" "monitoring_proxy_yace" {
  name = "yace-cloudwatch-read"
  role = aws_iam_role.monitoring_proxy_yace.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "tag:GetResources",
          "cloudwatch:GetMetricData",
          "cloudwatch:GetMetricStatistics",
          "cloudwatch:ListMetrics",
          "apigateway:GET",
          "aps:ListWorkspaces",
          "autoscaling:DescribeAutoScalingGroups",
          "dms:DescribeReplicationInstances",
          "dms:DescribeReplicationTasks",
          "ec2:DescribeTransitGatewayAttachments",
          "ec2:DescribeSpotFleetRequests",
          "shield:ListProtections",
          "storagegateway:ListGateways",
          "storagegateway:ListTagsForResource",
          "iam:ListAccountAliases",
        ]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "monitoring_proxy_yace" {
  name = "${local.name}-monitoring-proxy-yace"
  role = aws_iam_role.monitoring_proxy_yace.name

  tags = merge(local.tags, { Name = "${local.name}-monitoring-proxy-yace" })
}

module "ooni_monitoring_proxy" {
  source = "../../modules/ec2"

  stage = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "t3a.nano"

  name = "oonimnprx"
  ingress_rules = [{
    from_port   = 22,
    to_port     = 22,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port   = 80,
    to_port     = 80,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    // For the prometheus proxy:
    from_port   = 9200,
    to_port     = 9200,
    protocol    = "tcp"
    cidr_blocks = [for ip in flatten(data.dns_a_record_set.monitoring_host.*.addrs) : "${tostring(ip)}/32"]
    }, {
    // To query the cloudwatch exporter
    from_port   = 5000,
    to_port     = 5000,
    protocol    = "tcp"
    cidr_blocks = [for ip in flatten(data.dns_a_record_set.monitoring_host.*.addrs) : "${tostring(ip)}/32"]
  }]

  egress_rules = [{
    from_port   = 0,
    to_port     = 0,
    protocol    = "-1",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port        = 0,
    to_port          = 0,
    protocol         = "-1",
    ipv6_cidr_blocks = ["::/0"]
  }]

  sg_prefix = "oomnprx"
  tg_prefix = "mnpr"

  iam_instance_profile_name = aws_iam_instance_profile.monitoring_proxy_yace.name

  tags = merge(
    local.tags,
    { Name = "ooni-tier1-monitoringproxy" }
  )
}

resource "aws_route53_record" "monitoring_proxy_alias" {
  zone_id = local.dns_zone_ooni_io
  name    = "monitoringproxy.${local.environment}.ooni.io"
  type    = "CNAME"
  ttl     = 300

  records = [
    module.ooni_monitoring_proxy.aws_instance_public_dns
  ]
}

### OONI Services Clusters

module "ooniapi_cluster" {
  source = "../../modules/ecs_cluster"

  name       = "ooniapi-ecs-cluster"
  key_name   = module.adm_iam_roles.oonidevops_key_name
  vpc_id     = module.network.vpc_id
  subnet_ids = module.network.vpc_subnet_public[*].id

  # You need be careful how these are tweaked.
  asg_min = 2
  asg_max = 10

  instance_type = "t3a.large"

  monitoring_sg_ids = [
    # The clickhouse proxy has an nginx configuration
    # to proxy requests from the monitoring server
    # to the cluster instances
    module.ooni_clickhouse_proxy.ec2_sg_id,
    module.ooni_monitoring_proxy.ec2_sg_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-api-ecs-cluster" }
  )
}

# Cluster for services on tier >= 1
module "oonitier1plus_cluster" {
  source = "../../modules/ecs_cluster"

  name       = "oonitier1plus-ecs-cluster"
  key_name   = module.adm_iam_roles.oonidevops_key_name
  vpc_id     = module.network.vpc_id
  subnet_ids = module.network.vpc_subnet_private[*].id

  asg_min = 2
  asg_max = 5

  instance_type = "t3a.large"

  monitoring_sg_ids = [
    # The clickhouse proxy has an nginx configuration
    # to proxy requests from the monitoring server
    # to the cluster instances
    module.ooni_clickhouse_proxy.ec2_sg_id,
    module.ooni_monitoring_proxy.ec2_sg_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier1plus-ecs-cluster" }
  )
}

#### OONI Tier0

##### Elasticache valkey cache

resource "aws_elasticache_serverless_cache" "ooniapi" {
  name   = "ooniapi-${local.environment}-cache"
  engine = "valkey"
  cache_usage_limits {
    data_storage {
      maximum = 10
      unit    = "GB"
    }
    ecpu_per_second {
      maximum = 80100
    }
  }
  major_engine_version = "8"
  security_group_ids = [
    module.ooniapi_cluster.web_security_group_id,
    aws_security_group.elasticache_sg.id
  ]
  subnet_ids = module.network.vpc_subnet_private[*].id
}

locals {
  ooniapi_valkey_url = "valkeys://${aws_elasticache_serverless_cache.ooniapi.endpoint[0].address}:${aws_elasticache_serverless_cache.ooniapi.endpoint[0].port}"
}


resource "aws_security_group" "elasticache_sg" {
  description = "Allows access to port 6379 for the cache service"
  name_prefix = "ooni-elasticache"

  vpc_id = module.network.vpc_id

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group_rule" "elasticache_sg_rule" {

  type              = "ingress"
  from_port         = 6379
  to_port           = 6379
  protocol          = "tcp"
  cidr_blocks       = concat(module.network.vpc_subnet_private[*].cidr_block, module.network.vpc_subnet_public[*].cidr_block)
  security_group_id = aws_security_group.elasticache_sg.id
}


#### OONI Probe service

# For accessing the s3 bucket
# The S3 objects ooniprobe reads and writes: failed reports, its private
# config, and the anonymous credentials manifests
locals {
  ooniprobe_s3_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.ooniprobe_failed_reports.arn}/*"
      },
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.ooni_private_config_bucket.arn}/*"
      },
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${aws_s3_bucket.anoncred_manifests.arn}/*"
      },
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = "${aws_s3_bucket.anoncred_manifests.arn}/*"
      },
    ]
  })
}

module "ooniapi_ooniprobe_deployer" {
  source = "../../modules/ooniapi_service_deployer"

  # "blue_green" deploys this service with Podman Quadlet blue/green to the
  # dedicated Hetzner hosts instead of ECS; "both" deploys to ECS, then to
  # the hosts, so the ALB stays current until DNS moves.
  deploy_mode = "ecs"

  service_name            = "ooniprobe"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  trigger_paths           = ["ooniapi/services/ooniprobe/**", "ooniapi/common/**"]
  buildspec_path          = "ooniapi/services/ooniprobe/buildspec.yml"
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket

  ecs_service_name = module.ooniapi_ooniprobe.ecs_service_name
  ecs_cluster_name = module.ooniapi_cluster.cluster_name

  # Pre-wired for the future flip to deploy_mode = "blue_green" or "both";
  # commented out with the blue/green deploy secrets above
  # env_vars = {
  #   # backend-fsn forwards requests to these names; skip its address in
  #   # X-Forwarded-For, as for the ECS service
  #   TRUSTED_PROXIES = jsonencode(tolist(aws_route53_record.backend-fsn-ooni-org-_A_.records))
  #   # hardcoded IP for fastpath2.prod.prod.ooni.io
  #   FASTPATH_URL          = "http://10.0.0.32:8472"
  #   FASTPATH_URLS         = jsonencode([for h in local.fastpath_hosts : "http://${h}:8472"])
  #   FAILED_REPORTS_BUCKET = aws_s3_bucket.ooniprobe_failed_reports.bucket
  #   COLLECTOR_ID          = 4 # be sure this is different from dev
  #   CONFIG_BUCKET         = aws_s3_bucket.ooni_private_config_bucket.bucket
  #   TOR_TARGETS           = "tor_targets.json"
  #   PSIPHON_CONFIG        = "psiphon_config.json"
  #   ANONC_MANIFEST_BUCKET = aws_s3_bucket.anoncred_manifests.bucket
  #   ANONC_MANIFEST_FILE   = "manifest.json"
  # }
  # secrets                   = keys(local.ooniapi_deploy_service_secrets.ooniprobe)
  # service_secrets_arn       = aws_secretsmanager_secret.ooniapi_deploy_service_secrets["ooniprobe"].arn
  # deploy_ssh_key_secret_arn = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.arn
}

module "ooniapi_ooniprobe" {
  source = "../../modules/ooniapi_service"

  task_role_policy = local.ooniprobe_s3_policy

  # First run should be set on first run to bootstrap the task definition
  #first_run = true

  vpc_id = module.network.vpc_id

  service_name             = "ooniprobe"
  default_docker_image_url = "ooni/api-ooniprobe:latest"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id
  task_memory              = 1024


  task_secrets = {
    POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.arn
    JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.arn
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
    CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_write_url.arn
    ANONC_SECRET_KEY            = data.aws_ssm_parameter.anonc_secret_key.arn
  }

  task_environment = {
    # hardcoded IP for fastpath2.prod.prod.ooni.io
    FASTPATH_URL          = "http://10.0.0.32:8472"
    FASTPATH_URLS         = jsonencode([for h in local.fastpath_hosts : "http://${h}:8472"])
    FAILED_REPORTS_BUCKET = aws_s3_bucket.ooniprobe_failed_reports.bucket
    COLLECTOR_ID          = 4 # be sure this is different from dev
    CONFIG_BUCKET         = aws_s3_bucket.ooni_private_config_bucket.bucket
    TOR_TARGETS           = "tor_targets.json"
    PSIPHON_CONFIG        = "psiphon_config.json"
    ANONC_MANIFEST_BUCKET = aws_s3_bucket.anoncred_manifests.bucket
    ANONC_MANIFEST_FILE   = "manifest.json"
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  use_autoscaling       = false
  service_desired_count = 3
  # max_desired_count     = 8
  # autoscale_policies = [
  #   {
  #     resource_type     = "memory"
  #     name              = "memory"
  #     scaleout_treshold = 60
  #   }
  # ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-ooniprobe" }
  )
}

# Legacy ooniprobe service, used  to serve older probes. Identified by the
# X-Protocol-Version header that specifies the anonymous credentials protocol
# version.
module "ooniapi_ooniprobe_legacy" {
  source = "../../modules/ooniapi_service"

  task_role_policy = local.ooniprobe_s3_policy

  # First run should be set on first run to bootstrap the task definition
  # first_run = true

  vpc_id = module.network.vpc_id

  service_name             = "ooniprobe-legacy"
  default_docker_image_url = "ooni/api-ooniprobe:20260921-da8b057f"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id
  task_memory              = 1024

  task_secrets = {
    POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.arn
    JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.arn
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
    CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_write_url.arn
    ANONC_SECRET_KEY            = data.aws_ssm_parameter.anonc_secret_key.arn
  }

  task_environment = {
    # hardcoded IP for fastpath2.prod.prod.ooni.io
    FASTPATH_URL          = "http://10.0.0.32:8472"
    FASTPATH_URLS         = jsonencode([for h in local.fastpath_hosts : "http://${h}:8472"])
    FAILED_REPORTS_BUCKET = aws_s3_bucket.ooniprobe_failed_reports.bucket
    COLLECTOR_ID          = 4 # be sure this is different from dev
    CONFIG_BUCKET         = aws_s3_bucket.ooni_private_config_bucket.bucket
    TOR_TARGETS           = "tor_targets.json"
    PSIPHON_CONFIG        = "psiphon_config.json"
    ANONC_MANIFEST_BUCKET = aws_s3_bucket.anoncred_manifests.bucket
    ANONC_MANIFEST_FILE   = "manifest.json"
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  use_autoscaling       = false
  service_desired_count = 2

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-ooniprobe-legacy" }
  )
}

### Fastpath
module "ooni_fastpath" {
  source = "../../modules/ooni_fastpath"

  name = "fastpath"
  env  = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  public_subnet_cidr  = module.network.vpc_subnet_public[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "c6i.large"

  sg_prefix = "oonifastpath"
  tg_prefix = "fstp"

  monitoring_proxy_private_ip = module.ooni_monitoring_proxy.aws_instance_private_ip
  monitoring_proxy_public_ip  = module.ooni_monitoring_proxy.aws_instance_public_ip

  tags = local.tags
}

module "ooni_fastpath2" {
  source = "../../modules/ooni_fastpath"

  name = "fastpath2"
  env  = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  public_subnet_cidr  = module.network.vpc_subnet_public[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "c6i.large"

  sg_prefix = "oonifstp2"
  tg_prefix = "fp2"

  monitoring_proxy_private_ip = module.ooni_monitoring_proxy.aws_instance_private_ip
  monitoring_proxy_public_ip  = module.ooni_monitoring_proxy.aws_instance_public_ip

  tags = local.tags
}

# fastpath instance for reuploading reports to from the failed-measurements bucket
module "ooni_reuploader_fastpath" {
  source = "../../modules/ooni_fastpath"

  name = "reuploaderfastpath"
  env  = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  public_subnet_cidr  = module.network.vpc_subnet_public[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "t3a.small"

  sg_prefix = "oonirefp"
  tg_prefix = "refp"

  disk_size = 20

  monitoring_proxy_private_ip = module.ooni_monitoring_proxy.aws_instance_private_ip
  monitoring_proxy_public_ip  = module.ooni_monitoring_proxy.aws_instance_public_ip

  tags = local.tags
}

module "fastpath_builder" {
  source      = "../../modules/ooni_docker_build"
  trigger_tag = ""

  service_name            = "fastpath"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  buildspec_path          = "fastpath/buildspec.yml"
  trigger_paths           = ["fastpath/**"]
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket
}


#### Test Helpers Machines
#

# Registers the same oonidevops keypair used for the EC2 instances (see
# module.adm_iam_roles) as a DigitalOcean account key, so it can be installed
# on droplets via their ssh_keys argument too.
resource "digitalocean_ssh_key" "oonidevops" {
  name       = "oonidevops"
  public_key = jsondecode(data.aws_secretsmanager_secret_version.deploy_key.secret_string)["public_key"]
}

module "ooni_test_helpers_json" {
  source = "../../modules/ooni_th_binary_droplet"

  stage    = local.environment
  name     = "oonijsonth"
  hostname = "json.th"

  ssh_keys = [digitalocean_ssh_key.oonidevops.fingerprint]

  dns_zone_ooni_io = local.dns_zone_ooni_io
}

# Echo test helper requires a dedicated machine bc it's a tcp server,
# not an HTTP server. It's impossible to reroute using nginx
module "ooni_test_helpers_echo" {
  source = "../../modules/ooni_th_binary_droplet"

  stage    = local.environment
  name     = "ooniechoth"
  hostname = "echo.th"

  ssh_keys = [digitalocean_ssh_key.oonidevops.fingerprint]

  dns_zone_ooni_io = local.dns_zone_ooni_io
}


module "reuploader_builder" {
  source      = "../../modules/ooni_docker_build"
  trigger_tag = ""

  service_name            = "reuploader"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  buildspec_path          = "reuploader/buildspec.yml"
  trigger_paths           = ["reuploader/**"]
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket
}

module "reuploader" {
  source = "../../modules/scheduled_service"

  task_memory = 256

  vpc_id = module.network.vpc_id

  first_run                = true
  service_name             = "reuploader"
  default_docker_image_url = "ooni/reuploader:20260617-8b35a38f"
  schedule_expression      = "cron(30 0 * * ? 2000-2199)"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  scheduled_task_cluster   = module.ooniapi_cluster.cluster_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id

  task_environment = {
    AWS_REGION     = var.aws_region
    BATCH_SIZE     = 50000
    S3_BUCKET_NAME = data.aws_s3_bucket.ooniprobe_failed_reports_2026_04_10.bucket
    FASTPATH_API   = "http://${module.ooni_reuploader_fastpath.aws_instance_private_ip}:8472"
    LOG_LEVEL      = "DEBUG"
  }

  task_secrets = {
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-reuploader" }
  )
}

# For reuploader accessing the failed reports s3 bucket
resource "aws_iam_role_policy" "reuploader_role" {
  name = "${local.name}-task-role"
  role = module.reuploader.task_role_name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${data.aws_s3_bucket.ooniprobe_failed_reports_2026_04_10.arn}/*"
      },
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = data.aws_s3_bucket.ooniprobe_failed_reports_2026_04_10.arn
      },
      {
        Sid      = ""
        Effect   = "Allow"
        Action   = ["s3:DeleteObject"]
        Resource = "${data.aws_s3_bucket.ooniprobe_failed_reports_2026_04_10.arn}/*"
      }
    ]
  })
}




#### OONI Run service

module "ooniapi_oonirun_deployer" {
  source = "../../modules/ooniapi_service_deployer"

  # "blue_green" deploys this service with Podman Quadlet blue/green to the
  # dedicated Hetzner hosts instead of ECS; "both" deploys to ECS, then to
  # the hosts, so the ALB stays current until DNS moves.
  deploy_mode = "ecs"

  service_name            = "oonirun"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  trigger_paths           = ["ooniapi/services/oonirun/**", "ooniapi/common/**"]
  buildspec_path          = "ooniapi/services/oonirun/buildspec.yml"
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket

  ecs_service_name = module.ooniapi_oonirun.ecs_service_name
  ecs_cluster_name = module.ooniapi_cluster.cluster_name

  # Pre-wired for the future flip to deploy_mode = "blue_green" or "both";
  # commented out with the blue/green deploy secrets above
  # env_vars                  = {}
  # secrets                   = keys(local.ooniapi_deploy_service_secrets.oonirun)
  # service_secrets_arn       = aws_secretsmanager_secret.ooniapi_deploy_service_secrets["oonirun"].arn
  # deploy_ssh_key_secret_arn = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.arn
}

module "ooniapi_oonirun" {
  source = "../../modules/ooniapi_service"
  #first_run = true

  task_memory = 256
  vpc_id      = module.network.vpc_id

  service_name             = "oonirun"
  default_docker_image_url = "ooni/api-oonirun:latest"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id

  service_desired_count = 2

  task_secrets = {
    POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.arn
    JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.arn
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
    CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_oonirun_url.arn
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-oonirun" }
  )
}

#### OONI Findings service

module "ooniapi_oonifindings_deployer" {
  source = "../../modules/ooniapi_service_deployer"

  # "blue_green" deploys this service with Podman Quadlet blue/green to the
  # dedicated Hetzner hosts instead of ECS; "both" deploys to ECS, then to
  # the hosts, so the ALB stays current until DNS moves.
  deploy_mode = "ecs"

  service_name            = "oonifindings"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  trigger_paths           = ["ooniapi/services/oonifindings/**", "ooniapi/common/**"]
  buildspec_path          = "ooniapi/services/oonifindings/buildspec.yml"
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket

  ecs_service_name = module.ooniapi_oonifindings.ecs_service_name
  ecs_cluster_name = module.ooniapi_cluster.cluster_name

  # Pre-wired for the future flip to deploy_mode = "blue_green" or "both";
  # commented out with the blue/green deploy secrets above
  # env_vars                  = {}
  # secrets                   = keys(local.ooniapi_deploy_service_secrets.oonifindings)
  # service_secrets_arn       = aws_secretsmanager_secret.ooniapi_deploy_service_secrets["oonifindings"].arn
  # deploy_ssh_key_secret_arn = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.arn
}

module "ooniapi_oonifindings" {
  source = "../../modules/ooniapi_service"

  task_memory = 512
  # first_run          = true
  vpc_id = module.network.vpc_id

  service_name             = "oonifindings"
  default_docker_image_url = "ooni/api-oonifindings:latest"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id

  service_desired_count = 2

  task_secrets = {
    POSTGRESQL_URL              = data.aws_ssm_parameter.oonipg_url.arn
    JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.arn
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-oonifindings" }
  )
}


#### OONI Auth service

module "ooniapi_ooniauth_deployer" {
  source = "../../modules/ooniapi_service_deployer"

  # "blue_green" deploys this service with Podman Quadlet blue/green to the
  # dedicated Hetzner hosts instead of ECS; "both" deploys to ECS, then to
  # the hosts, so the ALB stays current until DNS moves.
  deploy_mode = "ecs"

  service_name            = "ooniauth"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  trigger_paths           = ["ooniapi/services/ooniauth/**", "ooniapi/common/**"]
  buildspec_path          = "ooniapi/services/ooniauth/buildspec.yml"
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket

  ecs_service_name = module.ooniapi_ooniauth.ecs_service_name
  ecs_cluster_name = module.ooniapi_cluster.cluster_name

  # Pre-wired for the future flip to deploy_mode = "blue_green" or "both";
  # commented out with the blue/green deploy secrets above
  # env_vars = {
  #   AWS_REGION           = var.aws_region
  #   EMAIL_SOURCE_ADDRESS = module.ooniapi_user.email_address
  #   SESSION_EXPIRY_DAYS  = 2
  #   LOGIN_EXPIRY_DAYS    = 7
  #   ADMIN_EMAILS = jsonencode([
  #     "maja@ooni.org",
  #     "arturo@ooni.org",
  #     "mehul@ooni.org",
  #     "norbel@ooni.org",
  #     "maria@ooni.org",
  #     "admin+dev@ooni.org",
  #     "luis@openobservatory.org",
  #     "contact@openobservatory.org"
  #   ])
  # }
  # secrets                   = keys(local.ooniapi_deploy_service_secrets.ooniauth)
  # service_secrets_arn       = aws_secretsmanager_secret.ooniapi_deploy_service_secrets["ooniauth"].arn
  # deploy_ssh_key_secret_arn = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.arn
}

module "ooniapi_ooniauth" {
  source = "../../modules/ooniapi_service"
  # first_run = true

  task_memory = 256
  vpc_id      = module.network.vpc_id

  service_name             = "ooniauth"
  default_docker_image_url = "ooni/api-ooniauth:latest"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.ooniapi_cluster.cluster_id

  service_desired_count = 2

  task_secrets = {
    JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.arn
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
    ACCOUNT_ID_HASHING_KEY      = data.aws_ssm_parameter.account_id_hashing_key.arn

    AWS_SECRET_ACCESS_KEY = module.ooniapi_user.aws_secret_access_key_arn
    AWS_ACCESS_KEY_ID     = module.ooniapi_user.aws_access_key_id_arn
  }
  task_environment = {
    AWS_REGION           = var.aws_region
    EMAIL_SOURCE_ADDRESS = module.ooniapi_user.email_address
    SESSION_EXPIRY_DAYS  = 2
    LOGIN_EXPIRY_DAYS    = 7
    ADMIN_EMAILS = jsonencode([
      "maja@ooni.org",
      "arturo@ooni.org",
      "mehul@ooni.org",
      "norbel@ooni.org",
      "maria@ooni.org",
      "admin+dev@ooni.org",
      "aaron@openobservatory.org",
      "luis@openobservatory.org",
      "contact@openobservatory.org"
    ])
  }

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id
  ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-ooniauth" }
  )
}

### OONI Measurements service

module "ooniapi_oonimeasurements_deployer" {
  source = "../../modules/ooniapi_service_deployer"

  # "blue_green" deploys this service with Podman Quadlet blue/green to the
  # dedicated Hetzner hosts instead of ECS; "both" deploys to ECS, then to
  # the hosts, so the ALB stays current until DNS moves.
  deploy_mode = "ecs"

  service_name            = "oonimeasurements"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  trigger_paths           = ["ooniapi/services/oonimeasurements/**", "ooniapi/common/**"]
  buildspec_path          = "ooniapi/services/oonimeasurements/buildspec.yml"
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket

  ecs_service_name = module.ooniapi_oonimeasurements.ecs_service_name
  ecs_cluster_name = module.oonitier1plus_cluster.cluster_name
  # ecs_cluster_name = module.ooniapi_cluster.cluster_name

  # Pre-wired for the future flip to deploy_mode = "blue_green" or "both";
  # commented out with the blue/green deploy secrets above
  # env_vars = {
  #   # backend-fsn forwards requests to these names; skip its address in
  #   # X-Forwarded-For, as for the ECS service
  #   TRUSTED_PROXIES = jsonencode(tolist(aws_route53_record.backend-fsn-ooni-org-_A_.records))
  #   # it has to be a json-compliant array
  #   OTHER_COLLECTORS                = jsonencode([for h in local.fastpath_hosts : "http://${h}:8475"])
  #   BASE_URL                        = "https://api.ooni.io"
  #   S3_BUCKET_NAME                  = "ooni-data-eu-fra"
  #   VALKEY_URL                      = local.ooniapi_valkey_url
  #   RATE_LIMITS                     = "4000/hour;400000/day;200000/7day"
  #   RATE_LIMITS_WHITELISTED_IPADDRS = jsonencode(["5.9.112.244"])
  #   RATE_LIMITS_UNMETERED_PAGES     = jsonencode(["/metrics", "/health"])
  # }
  # secrets                   = keys(local.ooniapi_deploy_service_secrets.oonimeasurements)
  # service_secrets_arn       = aws_secretsmanager_secret.ooniapi_deploy_service_secrets["oonimeasurements"].arn
  # deploy_ssh_key_secret_arn = aws_secretsmanager_secret.ooniapi_deploy_ssh_key.arn
}

module "ooniapi_oonimeasurements" {
  source = "../../modules/ooniapi_service"

  task_memory       = 1024
  memory_hard_limit = 3072

  first_run = true
  vpc_id    = module.network.vpc_id

  service_name             = "oonimeasurements"
  default_docker_image_url = "ooni/api-oonimeasurements:latest"
  stage                    = local.environment
  dns_zone_ooni_io         = local.dns_zone_ooni_io
  key_name                 = module.adm_iam_roles.oonidevops_key_name
  ecs_cluster_id           = module.oonitier1plus_cluster.cluster_id
  # ecs_cluster_id           = module.ooniapi_cluster.cluster_id

  task_secrets = {
    JWT_ENCRYPTION_KEY          = data.aws_ssm_parameter.jwt_secret.arn
    PROMETHEUS_METRICS_PASSWORD = data.aws_ssm_parameter.prometheus_metrics_password.arn
    CLICKHOUSE_URL              = data.aws_ssm_parameter.clickhouse_oonimeasurements_url.arn
    ACCOUNT_ID_HASHING_KEY      = data.aws_ssm_parameter.account_id_hashing_key.arn
  }

  task_environment = {
    # it has to be a json-compliant array
    OTHER_COLLECTORS                = jsonencode([for h in local.fastpath_hosts : "http://${h}:8475"])
    BASE_URL                        = "https://api.ooni.io"
    S3_BUCKET_NAME                  = "ooni-data-eu-fra"
    VALKEY_URL                      = local.ooniapi_valkey_url
    RATE_LIMITS                     = "4000/hour;400000/day;200000/7day"
    RATE_LIMITS_WHITELISTED_IPADDRS = jsonencode(["5.9.112.244"])
    RATE_LIMITS_UNMETERED_PAGES     = jsonencode(["/metrics", "/health"])
  }

  ooniapi_service_security_groups = [
    module.oonitier1plus_cluster.web_security_group_id,
    module.ooniapi_cluster.web_security_group_id
  ]

  use_autoscaling       = false
  service_desired_count = 4
  # max_desired_count     = 32 # 8gb (total mem) / 256mb (mem per task) = 32 tasks
  # autoscale_policies = [
  #   {
  #     name              = "memory"
  #     resource_type     = "memory"
  #     scaleout_treshold = 60
  #   }
  # ]

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-oonimeasurements" }
  )
}

### Tier2 testlists service
module "ooniapi_testlists" {
  source = "../../modules/ec2"

  stage = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "t3a.micro"

  name = "oonitestlists"
  ingress_rules = [{
    from_port   = 22,
    to_port     = 22,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port   = 80,
    to_port     = 80,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    // For the prometheus proxy:
    from_port   = 9200,
    to_port     = 9200,
    protocol    = "tcp"
    cidr_blocks = [for ip in flatten(data.dns_a_record_set.monitoring_host.*.addrs) : "${tostring(ip)}/32"]
    }, {
    from_port   = 9100,
    to_port     = 9100,
    protocol    = "tcp"
    cidr_blocks = ["${module.ooni_monitoring_proxy.aws_instance_private_ip}/32"]
  }]

  egress_rules = [{
    from_port   = 0,
    to_port     = 0,
    protocol    = "-1",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port        = 0,
    to_port          = 0,
    protocol         = "-1",
    ipv6_cidr_blocks = ["::/0"]
  }]

  sg_prefix = "oonitestl"
  tg_prefix = "tstl"

  disk_size = 20

  tags = merge(
    local.tags,
    { Name = "ooni-tier2-testlists" }
  )
}

resource "aws_route53_record" "testlists_alias" {
  zone_id = local.dns_zone_ooni_io
  name    = "testlist-ec2.${local.environment}.ooni.io"
  type    = "CNAME"
  ttl     = 300

  records = [
    module.ooniapi_testlists.aws_instance_public_dns
  ]
}

module "testlists_builder" {
  source      = "../../modules/ooni_docker_build"
  trigger_tag = ""

  service_name            = "testlists"
  repo                    = "ooni/backend"
  branch_name             = "master"
  environment             = local.environment
  buildspec_path          = "ooniapi/services/testlists/buildspec.yml"
  trigger_paths           = ["ooniapi/services/testlists/**", "ooniapi/common/**"]
  codestar_connection_arn = aws_codestarconnections_connection.oonidevops.arn

  codepipeline_bucket = aws_s3_bucket.ooniapi_codepipeline_bucket.bucket
}

#### OONI Tier0 API Frontend

module "ooniapi_frontend" {
  source = "../../modules/ooniapi_frontend"

  vpc_id     = module.network.vpc_id
  subnet_ids = module.network.vpc_subnet_public[*].id

  oonibackend_proxy_target_group_arn        = module.ooniapi_reverseproxy.alb_target_group_id
  ooniapi_oonirun_target_group_arn          = module.ooniapi_oonirun.alb_target_group_id
  ooniapi_ooniauth_target_group_arn         = module.ooniapi_ooniauth.alb_target_group_id
  ooniapi_ooniprobe_target_group_arn        = module.ooniapi_ooniprobe.alb_target_group_id
  ooniapi_ooniprobe_legacy_target_group_arn = module.ooniapi_ooniprobe_legacy.alb_target_group_id
  ooniapi_oonifindings_target_group_arn     = module.ooniapi_oonifindings.alb_target_group_id
  ooniapi_oonimeasurements_target_group_arn = module.ooniapi_oonimeasurements.alb_target_group_id
  ooniapi_testlists_target_group_arn        = module.ooniapi_testlists.alb_target_group_id

  ooniapi_service_security_groups = [
    module.ooniapi_cluster.web_security_group_id,
    module.oonitier1plus_cluster.web_security_group_id
  ]

  ooniapi_acm_certificate_arn = aws_acm_certificate.ooniapi_frontend.arn

  oonith_domains = [
    "*.th.ooni.org",
  ]

  stage            = local.environment
  dns_zone_ooni_io = local.dns_zone_ooni_io

  tags = merge(
    local.tags,
    { Name = "ooni-tier0-api-frontend" }
  )
}


## DNS

locals {
  ooniapi_frontend_alternative_domains = {
    "api.ooni.org" : local.dns_root_zone_ooni_org,
    "0.th.ooni.org" : local.dns_root_zone_ooni_org,
    "1.th.ooni.org" : local.dns_root_zone_ooni_org,
    "2.th.ooni.org" : local.dns_root_zone_ooni_org,
    "3.th.ooni.org" : local.dns_root_zone_ooni_org,
    "4.th.ooni.org" : local.dns_root_zone_ooni_org,
    "5.th.ooni.org" : local.dns_root_zone_ooni_org,
    "6.th.ooni.org" : local.dns_root_zone_ooni_org,
    "ams-pg.ooni.org" : local.dns_root_zone_ooni_org,
    "bouncer.ooni.io" : local.dns_root_zone_ooni_io,
    "registry.ooni.io" : local.dns_root_zone_ooni_io,
    "registry.proteus.ooni.io" : local.dns_root_zone_ooni_io,
    "orchestra.ooni.io" : local.dns_root_zone_ooni_io,
    "orchestrate.ooni.io" : local.dns_root_zone_ooni_io,
    "proteus.ooni.io" : local.dns_root_zone_ooni_io,
    "ooniauth.${local.environment}.ooni.io" : local.dns_zone_ooni_io,
    "ooniprobe.${local.environment}.ooni.io" : local.dns_zone_ooni_io,
    "oonirun.${local.environment}.ooni.io" : local.dns_zone_ooni_io,
    "oonimeasurements.${local.environment}.ooni.io" : local.dns_zone_ooni_io,
    "oonifindings.${local.environment}.ooni.io" : local.dns_zone_ooni_io,
    "testlists.${local.environment}.ooni.io" : local.dns_zone_ooni_io,
  }

  ooniapi_frontend_main_domain_name         = "api.${local.environment}.ooni.io"
  ooniapi_frontend_main_domain_name_zone_id = local.dns_zone_ooni_io
}

resource "aws_route53_record" "ooniapi_frontend_main" {
  name = local.ooniapi_frontend_main_domain_name

  zone_id = local.ooniapi_frontend_main_domain_name_zone_id
  type    = "A"

  alias {
    name                   = module.ooniapi_frontend.ooniapi_dns_name
    zone_id                = module.ooniapi_frontend.ooniapi_dns_zone_id
    evaluate_target_health = true
  }
}

resource "aws_route53_record" "ooniapi_frontend_alt" {
  for_each = local.ooniapi_frontend_alternative_domains

  name    = each.key
  zone_id = each.value
  type    = "A"

  alias {
    name                   = module.ooniapi_frontend.ooniapi_dns_name
    zone_id                = module.ooniapi_frontend.ooniapi_dns_zone_id
    evaluate_target_health = true
  }
}

# TODO: currently the certificate is hardcoded
resource "aws_acm_certificate" "ooniapi_frontend" {
  domain_name       = local.ooniapi_frontend_main_domain_name
  validation_method = "DNS"

  tags = local.tags

  subject_alternative_names = keys(local.ooniapi_frontend_alternative_domains)

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "ooniapi_frontend_cert_validation" {
  for_each = {
    for dvo in aws_acm_certificate.ooniapi_frontend.domain_validation_options : dvo.domain_name => {
      name        = dvo.resource_record_name
      record      = dvo.resource_record_value
      type        = dvo.resource_record_type
      domain_name = dvo.domain_name
    }
  }

  allow_overwrite = true
  name            = each.value.name
  records         = [each.value.record]
  ttl             = 60
  type            = each.value.type
  zone_id         = lookup(local.ooniapi_frontend_alternative_domains, each.value.domain_name, local.dns_zone_ooni_io)
}

resource "aws_acm_certificate_validation" "ooniapi_frontend" {
  certificate_arn         = aws_acm_certificate.ooniapi_frontend.arn
  validation_record_fqdns = [for record in aws_route53_record.ooniapi_frontend_cert_validation : record.fqdn]
}


## Code signing setup

module "ooni_codesign_box" {
  source = "../../modules/ec2"

  stage = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_cloudhsm[0].id
  private_subnet_cidr = module.network.vpc_subnet_cloudhsm[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "t3.micro"

  name = "codesign-box"
  ingress_rules = [{
    from_port   = 22,
    to_port     = 22,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port   = 2223,
    to_port     = 2225,
    protocol    = "tcp",
    cidr_blocks = module.network.vpc_subnet_cloudhsm[*].cidr_block,
  }]

  egress_rules = [{
    from_port   = 0,
    to_port     = 0,
    protocol    = "-1",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port        = 0,
    to_port          = 0,
    protocol         = "-1",
    ipv6_cidr_blocks = ["::/0"],
  }]

  sg_prefix = "sgn"
  tg_prefix = "sgn"

  disk_size = 20

  # This host will be turned off most of the times and
  # the monitoring system will think it's down, so it's
  # not worth monitoring
  monitoring_active = "false"

  tags = merge(
    local.tags,
    { Name = "ooni-tier3-codesign" }
  )
}


## Ansible controller setup

module "ansible_controller" {
  source = "../../modules/ansible_controller"

  vpc_id    = module.network.vpc_id
  subnet_id = module.network.vpc_subnet_public[0].id
  key_name  = module.adm_iam_roles.oonidevops_key_name

  dns_zone_ooni_io = local.dns_zone_ooni_io

  monitoring_sg_ids = [
    module.ooni_clickhouse_proxy.ec2_sg_id,
    module.ooni_monitoring_proxy.ec2_sg_id
  ]

  tags = {
    Environment = local.environment
  }

  monitoring_active = "false"
}

### Ooni monitoring

module "ooni_monitoring" {
  source      = "../../modules/ooni_monitoring"
  environment = local.environment
  aws_region  = var.aws_region

  tags = local.tags
}

# Jump host for accessing postgres
module "ooni_jumphost" {
  source = "../../modules/ec2"

  stage = local.environment

  vpc_id              = module.network.vpc_id
  subnet_id           = module.network.vpc_subnet_public[0].id
  private_subnet_cidr = module.network.vpc_subnet_private[*].cidr_block
  dns_zone_ooni_io    = local.dns_zone_ooni_io

  key_name      = module.adm_iam_roles.oonidevops_key_name
  instance_type = "t3.micro"

  name = "jumphost"
  ingress_rules = [{
    from_port   = 22,
    to_port     = 22,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port   = 80, # for dehydrated challenge
    to_port     = 80,
    protocol    = "tcp",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port   = 9100, # for node exporter metrics
    to_port     = 9100,
    protocol    = "tcp"
    cidr_blocks = ["${module.ooni_monitoring_proxy.aws_instance_private_ip}/32", "${module.ooni_monitoring_proxy.aws_instance_public_ip}/32"],
  }]

  egress_rules = [{
    from_port   = 0,
    to_port     = 0,
    protocol    = "-1",
    cidr_blocks = ["0.0.0.0/0"],
    }, {
    from_port        = 0,
    to_port          = 0,
    protocol         = "-1",
    ipv6_cidr_blocks = ["::/0"],
  }]

  sg_prefix = "oonijump"
  tg_prefix = "jump"

  disk_size = 20

  # This host will be turned off most of the times and
  # the monitoring system will think it's down, so it's
  # not worth monitoring
  monitoring_active = "false"

  tags = merge(
    local.tags,
    { Name = "ooni-tier3-jumph" }
  )
}

resource "aws_route53_record" "jumphost_alias" {
  zone_id = local.dns_zone_ooni_io
  name    = "jumphost.${local.environment}.ooni.io"
  type    = "CNAME"
  ttl     = 300

  records = [
    module.ooni_jumphost.aws_instance_public_dns
  ]
}

resource "aws_route53_record" "detector_panel_alias" {
  zone_id = local.dns_zone_ooni_io
  name    = "detector-panel.${local.environment}.ooni.io"
  type    = "A"
  ttl     = 300

  records = [
    # Airflow host
    "142.132.254.225"
  ]
}
