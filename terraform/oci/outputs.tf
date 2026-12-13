output "cluster_id" {
  description = "OCID of the OKE cluster."
  value       = oci_containerengine_cluster.main.id
}

output "kubeconfig_command" {
  description = "OCI CLI command to generate a kubeconfig for this cluster."
  value       = "oci ce cluster create-kubeconfig --cluster-id ${oci_containerengine_cluster.main.id} --region ${var.region} --token-version 2.0.0 --kube-endpoint PUBLIC_ENDPOINT"
}

output "database_url_template" {
  description = "DATABASE_URL for the backend (runtime role netmapper_app), without the password. Replace <password> with the URL-encoded password of netmapper_app. Create the database and the roles first (see README.md)."
  value       = "postgresql+psycopg://netmapper_app:<password>@${var.postgres_private_ip}:5432/netmapper?sslmode=require"
}

output "database_migration_url_template" {
  description = "DATABASE_MIGRATION_URL for the migrations (owner role netmapper_owner), without the password. Replace <password> with the URL-encoded password of netmapper_owner."
  value       = "postgresql+psycopg://netmapper_owner:<password>@${var.postgres_private_ip}:5432/netmapper?sslmode=require"
}

output "postgres_db_system_ocid" {
  description = "OCID of the OCI Database with PostgreSQL DB system."
  value       = oci_psql_db_system.main.id
}

output "ocir_paths" {
  description = "Full OCIR image paths. Region key (e.g. iad for us-ashburn-1) is used as the registry prefix."
  value = {
    backend  = "${var.region}.ocir.io/<namespace>/netmapper-backend"
    frontend = "${var.region}.ocir.io/<namespace>/netmapper-frontend"
    # Replace <namespace> with your OCI tenancy namespace:
    #   oci os ns get
  }
}

output "vault_secret_ocids" {
  description = "OCIDs of the Vault secrets for NETMAPPER_ENCRYPTION_KEY and NETMAPPER_JWT_SECRET."
  value = {
    encryption_key = oci_vault_secret.encryption_key.id
    jwt_secret     = oci_vault_secret.jwt_secret.id
  }
}

output "vault_ocid" {
  description = "OCID of the OCI Vault."
  value       = oci_kms_vault.main.id
}
