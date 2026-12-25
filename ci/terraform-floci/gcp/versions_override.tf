# Dev and CI only. scripts/terraform-floci.sh copies this file into a
# scratch copy of terraform/gcp. Terraform merges it over the provider
# block in versions.tf, so the module itself stays unchanged.
#
# Every Google API the module calls goes to the local floci-gcp emulator.
# The access token is a throwaway value: floci-gcp does not check it.
provider "google" {
  project = var.project_id
  region  = var.region

  access_token          = "floci-ci-fake-token"
  user_project_override = false

  artifact_registry_custom_endpoint  = "${var.floci_endpoint}/v1/"
  compute_custom_endpoint            = "${var.floci_endpoint}/compute/v1/"
  container_custom_endpoint          = "${var.floci_endpoint}/container/v1/"
  iam_custom_endpoint                = "${var.floci_endpoint}/"
  iam_beta_custom_endpoint           = "${var.floci_endpoint}/v1/"
  iam_credentials_custom_endpoint    = "${var.floci_endpoint}/v1/"
  resource_manager_custom_endpoint   = "${var.floci_endpoint}/v1/"
  secret_manager_custom_endpoint     = "${var.floci_endpoint}/v1/"
  service_networking_custom_endpoint = "${var.floci_endpoint}/v1/"
  service_usage_custom_endpoint      = "${var.floci_endpoint}/v1/"
  sql_custom_endpoint                = "${var.floci_endpoint}/sql/v1beta4/"
}
