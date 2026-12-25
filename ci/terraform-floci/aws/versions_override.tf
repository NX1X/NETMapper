# Dev and CI only. scripts/terraform-floci.sh copies this file into a
# scratch copy of terraform/aws. Terraform merges it over the provider
# block in versions.tf, so the module itself stays unchanged.
#
# Every AWS service the module calls goes to the local Floci emulator.
# The credentials are throwaway values that the emulator accepts.
provider "aws" {
  region     = var.region
  access_key = "test"
  secret_key = "test"

  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  skip_region_validation      = true

  endpoints {
    acm            = var.floci_endpoint
    ec2            = var.floci_endpoint
    ecr            = var.floci_endpoint
    eks            = var.floci_endpoint
    elbv2          = var.floci_endpoint
    iam            = var.floci_endpoint
    rds            = var.floci_endpoint
    secretsmanager = var.floci_endpoint
    sts            = var.floci_endpoint
  }
}
