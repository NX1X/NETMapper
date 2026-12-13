terraform {
  required_version = "~> 1.15"

  required_providers {
    oci = {
      source  = "oracle/oci"
      version = "8.29.0"
    }
  }
}

provider "oci" {
  tenancy_ocid = var.tenancy_ocid
  region       = var.region
  # Auth is driven by environment:
  #   - Instance principal (recommended on OCI compute):
  #       OCI_CLI_AUTH=instance_principal
  #   - User principal (local workstation):
  #       ~/.oci/config with user_ocid, fingerprint, key_file set.
  # Do NOT hard-code credentials here.
}
