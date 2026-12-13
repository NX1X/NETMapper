output "cluster_endpoint" {
  description = "HTTPS endpoint of the DOKS Kubernetes API server."
  value       = digitalocean_kubernetes_cluster.main.endpoint
}

output "kubeconfig_command" {
  description = "Run this command to configure kubectl to point at the new cluster."
  value       = "doctl kubernetes cluster kubeconfig save ${digitalocean_kubernetes_cluster.main.name}"
}

output "postgres_host" {
  description = "Private hostname of the Managed PostgreSQL cluster (reachable from within the VPC)."
  value       = digitalocean_database_cluster.postgres.private_host
}

output "postgres_port" {
  description = "Port of the Managed PostgreSQL cluster."
  value       = digitalocean_database_cluster.postgres.port
}

output "postgres_database" {
  description = "Name of the PostgreSQL database used by NETMapper."
  value       = digitalocean_database_db.netmapper.name
}

output "postgres_admin_user" {
  description = "Admin user of the Managed PostgreSQL cluster (doadmin). Use it only for the bootstrap in README.md."
  value       = digitalocean_database_cluster.postgres.user
}

output "postgres_admin_password" {
  description = "Admin password of the Managed PostgreSQL cluster. Read it with: terraform output -raw postgres_admin_password"
  value       = digitalocean_database_cluster.postgres.password
  sensitive   = true
}

output "postgres_owner_user" {
  description = "PostgreSQL owner role (schema owner, runs the migrations)."
  value       = digitalocean_database_user.owner.name
}

output "postgres_owner_password" {
  description = "Password of the owner role. Read it with: terraform output -raw postgres_owner_password"
  value       = digitalocean_database_user.owner.password
  sensitive   = true
}

output "postgres_app_user" {
  description = "PostgreSQL runtime role that the backend connects as."
  value       = digitalocean_database_user.app.name
}

output "postgres_app_password" {
  description = "Password of the runtime role. Read it with: terraform output -raw postgres_app_password"
  value       = digitalocean_database_user.app.password
  sensitive   = true
}

output "cluster_subnet" {
  description = "Pod CIDR of the DOKS cluster. A good value for forwarded_allow_ips."
  value       = digitalocean_kubernetes_cluster.main.cluster_subnet
}

output "load_balancer_ip" {
  description = "Public IP address of the DigitalOcean Load Balancer serving the NETMapper frontend."
  value       = try(kubernetes_service_v1.frontend.status[0].load_balancer[0].ingress[0].ip, "pending")
}

output "spaces_bucket_name" {
  description = "Name of the DigitalOcean Spaces bucket for SBOM artifact storage."
  value       = digitalocean_spaces_bucket.sbom.name
}

output "spaces_bucket_domain" {
  description = "Endpoint domain for the DigitalOcean Spaces bucket."
  value       = digitalocean_spaces_bucket.sbom.bucket_domain_name
}
