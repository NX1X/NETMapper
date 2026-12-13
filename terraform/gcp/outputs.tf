output "cluster_endpoint" {
  description = "GKE cluster API server endpoint."
  value       = var.enable_autopilot ? google_container_cluster.autopilot[0].endpoint : google_container_cluster.standard[0].endpoint
  sensitive   = true
}

output "kubeconfig_command" {
  description = "gcloud command to fetch credentials for this cluster."
  value       = "gcloud container clusters get-credentials ${var.cluster_name} --region ${var.region} --project ${var.project_id}"
}

output "lb_ip" {
  description = "Reserved static external IP for the GKE Ingress load balancer. Create a DNS A record pointing your domain here."
  value       = google_compute_global_address.lb.address
}

output "lb_ip_name" {
  description = "Name of the reserved static IP. Use it in the Ingress annotation kubernetes.io/ingress.global-static-ip-name."
  value       = google_compute_global_address.lb.name
}

output "cloudsql_connection_name" {
  description = "Cloud SQL instance connection name (project:region:instance). Use with Cloud SQL Auth Proxy or the alloydb connector."
  value       = google_sql_database_instance.main.connection_name
}

output "cloudsql_private_ip" {
  description = "Private IP address of the Cloud SQL instance. Only reachable from inside the VPC."
  value       = google_sql_database_instance.main.private_ip_address
}

output "artifact_registry_paths" {
  description = "Full Docker image paths for the Artifact Registry repositories."
  value = {
    backend  = "${var.region}-docker.pkg.dev/${var.project_id}/netmapper-backend/netmapper-backend"
    frontend = "${var.region}-docker.pkg.dev/${var.project_id}/netmapper-frontend/netmapper-frontend"
  }
}

output "secret_manager_paths" {
  description = "Resource names (paths) of the Secret Manager secrets."
  value = {
    encryption_key = google_secret_manager_secret.encryption_key.name
    jwt_secret     = google_secret_manager_secret.jwt_secret.name
  }
}

output "workload_identity_sa_email" {
  description = "Email of the Google Service Account used for Workload Identity. Annotate the Kubernetes ServiceAccount with: iam.gke.io/gcp-service-account=<this value>."
  value       = google_service_account.netmapper_workload.email
}
