terraform {
  required_version = "~> 1.15"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "1.70.2"
    }
  }
}

# The API token comes from the HCLOUD_TOKEN environment variable. Never put
# it in a tfvars file.
provider "hcloud" {}
