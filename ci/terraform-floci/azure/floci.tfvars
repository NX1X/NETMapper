# Dev and CI only. Fake values for the local floci-az emulator.
# scripts/terraform-floci.sh sets floci_metadata_host and the passwords,
# keys and secrets.
subscription_id     = "00000000-0000-0000-0000-000000000001"
location            = "eastus"
resource_group_name = "netmapper-ci-rg"
environment         = "ci"
# A syntactically valid reference with a fake digest. Nothing pulls it.
backend_image = "nx1x/netmapper-backend:0.0.0@sha256:0000000000000000000000000000000000000000000000000000000000000000"
