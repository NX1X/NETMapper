output "frontend_ip" {
  description = "IPv4 address of the NETMapper frontend LXC container. Point your browser or reverse proxy here (port 80, which maps to container port 8080)."
  value       = local.frontend_host
}

output "backend_ip" {
  description = "IPv4 address of the NETMapper backend LXC container (port 8000). The Proxmox firewall lets only the frontend container reach port 8000 (when the datacenter firewall is on)."
  value       = local.backend_host
}

output "postgres_ip" {
  description = "IPv4 address of the PostgreSQL LXC container (port 5432). pg_hba.conf accepts the roles netmapper_owner and netmapper_app only from the backend container IP, only over TLS."
  value       = local.postgres_host
}

output "frontend_url" {
  description = "HTTP URL of the NETMapper frontend (no TLS by default; add a reverse proxy + cert for HTTPS)."
  value       = "http://${local.frontend_host}"
}

output "backend_url" {
  description = "HTTP URL of the NETMapper backend API. Only the frontend container may reach it; users go through frontend_url."
  value       = "http://${local.backend_host}:8000"
}

output "backend_vmid" {
  description = "Proxmox VMID of the backend LXC container."
  value       = proxmox_virtual_environment_container.backend.vm_id
}

output "frontend_vmid" {
  description = "Proxmox VMID of the frontend LXC container."
  value       = proxmox_virtual_environment_container.frontend.vm_id
}

output "postgres_vmid" {
  description = "Proxmox VMID of the PostgreSQL LXC container."
  value       = proxmox_virtual_environment_container.postgres.vm_id
}
