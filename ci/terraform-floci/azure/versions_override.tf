# Dev and CI only. scripts/terraform-floci.sh copies this file into a
# scratch copy of terraform/azure. Terraform merges it over the provider
# block in versions.tf, so the module itself stays unchanged.
#
# environment = "stack" makes the provider read the cloud endpoints from
# the metadata host, which is the local floci-az emulator. The tenant,
# client and secret are the emulator's public development values, not
# real Azure credentials.
provider "azurerm" {
  use_cli = false

  environment   = "stack"
  metadata_host = var.floci_metadata_host

  subscription_id = var.subscription_id
  tenant_id       = "00000000-0000-0000-0000-000000000002"
  client_id       = "11111111-1111-1111-1111-111111111111"
  client_secret   = "floci-az-dev-secret"

  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = true
    }
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}
