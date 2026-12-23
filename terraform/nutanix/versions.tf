terraform {
  required_version = "~> 1.15"

  required_providers {
    nutanix = {
      source  = "nutanix/nutanix"
      version = "2.5.1"
    }
  }
}

# Prism Central address and credentials come from the environment:
# NUTANIX_ENDPOINT, NUTANIX_USERNAME, NUTANIX_PASSWORD, and optionally
# NUTANIX_PORT and NUTANIX_INSECURE. Never put them in a tfvars file.
provider "nutanix" {}
