# Dev and CI only. The emulator URL, set by scripts/terraform-floci.sh.
variable "floci_endpoint" {
  description = "URL of the local Floci emulator."
  type        = string
}
