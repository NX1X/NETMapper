# Dev and CI only. The emulator address (host:port), set by
# scripts/terraform-floci.sh.
variable "floci_metadata_host" {
  description = "host:port of the local floci-az emulator."
  type        = string
}
