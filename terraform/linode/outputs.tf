output "cluster_api_endpoint" {
  description = "HTTPS endpoint of the LKE Kubernetes API server."
  value       = "https://${linode_lke_cluster.main.api_endpoints[0]}"
}

output "kubeconfig_command" {
  description = "Retrieve the kubeconfig via the Linode CLI and merge it into your local ~/.kube/config."
  value       = "linode-cli lke kubeconfig-view ${linode_lke_cluster.main.id} --json | jq -r '.[].kubeconfig' | base64 -d > ~/.kube/netmapper-linode.yaml && export KUBECONFIG=~/.kube/netmapper-linode.yaml"
}

output "postgres_host" {
  description = "Primary hostname of the Linode Managed PostgreSQL cluster."
  value       = linode_database_postgresql_v2.main.host_primary
}

output "postgres_port" {
  description = "Port of the Linode Managed PostgreSQL cluster."
  value       = linode_database_postgresql_v2.main.port
}

output "postgres_root_username" {
  description = "Root username of the Linode Managed PostgreSQL cluster. Read it with: terraform output -raw postgres_root_username"
  value       = linode_database_postgresql_v2.main.root_username
  sensitive   = true
}

output "postgres_root_password" {
  description = "Root password of the Linode Managed PostgreSQL cluster. Read it with: terraform output -raw postgres_root_password"
  value       = linode_database_postgresql_v2.main.root_password
  sensitive   = true
}

output "load_balancer_ip" {
  description = "Public IP address of the Linode NodeBalancer serving the NETMapper frontend."
  value       = try(kubernetes_service_v1.frontend.status[0].load_balancer[0].ingress[0].ip, "pending")
}

output "object_storage_bucket" {
  description = "Label of the Linode Object Storage bucket for SBOM artifact storage."
  value       = linode_object_storage_bucket.sbom.label
}

output "object_storage_hostname" {
  description = "Hostname of the Linode Object Storage bucket (S3-compatible)."
  value       = linode_object_storage_bucket.sbom.hostname
}
