# Dev and CI only. Fake values for the local Floci emulator.
# scripts/terraform-floci.sh sets floci_endpoint and postgres_password.
region      = "us-east-1"
environment = "ci"
# Leave ACM and the HTTPS listener out: no domain to validate.
enable_acm  = false
domain_name = ""
