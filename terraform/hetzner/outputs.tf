output "server_ipv4" {
  description = "Public IPv4 address of the NETMapper server. With domain_name, point the DNS A record here."
  value       = hcloud_server.main.ipv4_address
}

output "server_ipv6" {
  description = "Public IPv6 address of the NETMapper server."
  value       = hcloud_server.main.ipv6_address
}

output "url" {
  description = "URL of NETMapper: https://<domain_name> with the HTTPS overlay, else plain http://<IPv4> (login over plain HTTP needs cookie_secure = false)."
  value       = local.https ? "https://${var.domain_name}" : "http://${hcloud_server.main.ipv4_address}"
}

output "ssh_command" {
  description = "SSH command for the server. Allowed only from admin_cidrs."
  value       = "ssh root@${hcloud_server.main.ipv4_address}"
}

output "setup_code_command" {
  description = "Run on the server after cloud-init finishes: prints the one-time setup code for the first-setup page."
  value       = "cloud-init status --wait && cd /opt/netmapper && docker compose logs backend | grep 'SETUP CODE'"
}

output "server_id" {
  description = "Hetzner Cloud ID of the server."
  value       = hcloud_server.main.id
}
