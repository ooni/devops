variable "aws_region" {
  description = "The AWS region to create things in."
  default     = "eu-central-1"
}

variable "service_name" {
  description = "short service name. will become the first part of the fqdn eg. <service_name>.prod.ooni.io"
}

variable "buildspec_path" {
  description = "relative path in the repo to the buildspec eg. api/fastapi/buildspec.yml"
}

variable "codepipeline_bucket" {
  description = "specify a unique bucket to store build artifacts"
}

variable "codestar_connection_arn" {
}

variable "branch_name" {
  default = "main"
}

variable "repo" {
  default = "ooni/backend"
}

variable "trigger_paths" {
  description = "path filters for push changes which trigger the codepipeline, e.g. [\"ooniapi/services/oonirun/**\", \"ooniapi/common/**\"]"
  type        = list(string)
}

variable "ecs_cluster_name" {
  description = "id of the cluster to deploy into"
}

variable "ecs_service_name" {
  description = "id of the service in the cluster to deploy"
}

variable "legacy_ecs_service_name" {
  description = "service to deploy the build's -legacy image to"
  default     = null
}

variable "environment" {
  description = "Deployment environment (e.g., prod, dev)"
  type        = string
}
