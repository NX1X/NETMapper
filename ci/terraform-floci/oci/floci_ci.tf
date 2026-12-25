# Dev and CI only. Path of the throwaway API key that
# scripts/terraform-floci.sh generates for each run.
variable "floci_private_key_path" {
  description = "Path of the throwaway PEM key for the local floci-oci emulator."
  type        = string
}
