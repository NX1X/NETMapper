# Dev and CI only. scripts/terraform-floci.sh copies this file into a
# scratch copy of terraform/oci. Terraform merges it over the provider
# block in versions.tf, so the module itself stays unchanged.
#
# floci-oci reads the tenancy from the request signature but never checks
# the signature, so the user, the fingerprint and the key are throwaway
# values. The script generates the key at run time. The per-client
# endpoints come from the TF_VAR_CLIENT_HOST_OVERRIDES environment
# variable, which the script also sets.
provider "oci" {
  tenancy_ocid     = var.tenancy_ocid
  region           = var.region
  auth             = "APIKey"
  user_ocid        = "ocid1.user.oc1..flociciuser"
  fingerprint      = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
  private_key_path = var.floci_private_key_path
}
