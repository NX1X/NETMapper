# Dev and CI only. The emulator URL, set by scripts/terraform-floci.sh.
variable "floci_endpoint" {
  description = "URL of the local floci-gcp emulator, without a trailing slash."
  type        = string
}
