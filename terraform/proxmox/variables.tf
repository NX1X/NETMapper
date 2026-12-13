variable "proxmox_api_url" {
  description = "URL of the Proxmox VE API endpoint, e.g. https://pve.example.com:8006/api2/json. Must include the scheme and port."
  type        = string
}

variable "proxmox_api_token" {
  description = "Proxmox API token in the format 'USER@REALM!TOKENID=UUID'. The associated token must have Administrator role on the target node and storage. Never commit this value."
  type        = string
  sensitive   = true
}

variable "proxmox_tls_insecure" {
  description = "Set to true to skip TLS certificate verification for the Proxmox API. Only acceptable for self-signed certs in isolated lab environments; false in production."
  type        = bool
  default     = false
}

variable "proxmox_ssh_user" {
  description = "SSH user for Proxmox host access used by the bpg/proxmox provider for file operations (e.g. uploading templates). Must have SSH access to the node."
  type        = string
  default     = "root"
}

variable "proxmox_node" {
  description = "Name of the Proxmox VE node (host) where all LXC containers will be created."
  type        = string
  default     = "pve"
}

variable "lxc_template_file_id" {
  description = "Volume ID of the Debian 12 LXC template on the Proxmox node, as 'pveam list local' shows it. Download it with 'pveam download local <file>' (see README)."
  type        = string
  default     = "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst"
}

variable "ssh_public_keys" {
  description = "SSH public keys for root in each LXC container. The remote-exec provisioners log in as root with the matching private key from your SSH agent, so at least one key is required."
  type        = list(string)

  validation {
    condition     = length(var.ssh_public_keys) > 0
    error_message = "ssh_public_keys needs at least one key: the startup scripts run over SSH as root."
  }
}

variable "cookie_secure" {
  description = "Value for NETMAPPER_COOKIE_SECURE on the backend. Keep true when users reach NETMapper over HTTPS (a TLS reverse proxy in front of the frontend container). The frontend container itself serves plain HTTP on port 80; over plain HTTP, login fails unless this is false. Set false only on a trusted lab network."
  type        = bool
  default     = true
}

variable "storage_pool" {
  description = "Proxmox storage pool name where LXC container rootfs and data volumes will be created (e.g. local-lvm, local-zfs, ceph-pool)."
  type        = string
  default     = "local-lvm"
}

variable "network_bridge" {
  description = "Proxmox network bridge to attach all LXC containers to (e.g. vmbr0)."
  type        = string
  default     = "vmbr0"
}

variable "backend_vmid" {
  description = "VMID for the NETMapper backend LXC container. Must be unique on the Proxmox node."
  type        = number
  default     = 200
}

variable "frontend_vmid" {
  description = "VMID for the NETMapper frontend LXC container. Must be unique on the Proxmox node."
  type        = number
  default     = 201
}

variable "postgres_vmid" {
  description = "VMID for the PostgreSQL LXC container. Must be unique on the Proxmox node."
  type        = number
  default     = 202
}

variable "backend_ip" {
  description = "Static IPv4 address for the backend LXC container in CIDR notation (e.g. 192.168.1.10/24). Must be within your network bridge's subnet."
  type        = string
  default     = "192.168.1.10/24"
}

variable "frontend_ip" {
  description = "Static IPv4 address for the frontend LXC container in CIDR notation (e.g. 192.168.1.11/24)."
  type        = string
  default     = "192.168.1.11/24"
}

variable "postgres_ip" {
  description = "Static IPv4 address for the PostgreSQL LXC container in CIDR notation (e.g. 192.168.1.12/24)."
  type        = string
  default     = "192.168.1.12/24"
}

variable "gateway" {
  description = "Default gateway IP for all LXC containers."
  type        = string
  default     = "192.168.1.1"
}

variable "backend_memory_mb" {
  description = "RAM allocation for the backend LXC container in megabytes."
  type        = number
  default     = 1024
}

variable "frontend_memory_mb" {
  description = "RAM allocation for the frontend LXC container in megabytes."
  type        = number
  default     = 512
}

variable "postgres_memory_mb" {
  description = "RAM allocation for the PostgreSQL LXC container in megabytes."
  type        = number
  default     = 1024
}

variable "backend_cores" {
  description = "Number of CPU cores for the backend LXC container."
  type        = number
  default     = 2
}

variable "frontend_cores" {
  description = "Number of CPU cores for the frontend LXC container."
  type        = number
  default     = 1
}

variable "postgres_cores" {
  description = "Number of CPU cores for the PostgreSQL LXC container."
  type        = number
  default     = 2
}

variable "netmapper_encryption_key" {
  description = "Fernet encryption key for switch credentials at rest (NETMAPPER_ENCRYPTION_KEY). Losing this key makes all stored switch passwords unrecoverable. Generate with: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\"."
  type        = string
  sensitive   = true
}

variable "netmapper_jwt_secret" {
  description = "Secret used to sign NETMapper JWT tokens (NETMAPPER_JWT_SECRET). Changing this value invalidates all active sessions."
  type        = string
  sensitive   = true
}

variable "postgres_owner_password" {
  description = "Password for the PostgreSQL owner role netmapper_owner. It owns the schema and runs the migrations (DATABASE_MIGRATION_URL). Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.postgres_owner_password) >= 16
    error_message = "postgres_owner_password must be at least 16 characters."
  }
}

variable "postgres_app_password" {
  description = "Password for the PostgreSQL runtime role netmapper_app that the backend connects as (DATABASE_URL). Data access only: no CREATE, no DROP. Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.postgres_app_password) >= 16
    error_message = "postgres_app_password must be at least 16 characters."
  }
}

variable "admin_cidrs" {
  description = "Required. Addresses (CIDR) allowed to reach SSH (port 22) on the three containers: the host that runs Terraform (the provisioners log in over SSH) and your admin workstation. 0.0.0.0/0 is refused."
  type        = list(string)

  validation {
    condition     = length(var.admin_cidrs) > 0 && alltrue([for c in var.admin_cidrs : can(cidrhost(c, 0)) && c != "0.0.0.0/0"])
    error_message = "admin_cidrs must list at least one valid IPv4 CIDR, and must not contain 0.0.0.0/0."
  }
}

variable "client_cidrs" {
  description = "Required. Addresses (CIDR) allowed to reach the app on the frontend container (port 80), for example your LAN (192.168.1.0/24) or your TLS reverse proxy (x.x.x.x/32)."
  type        = list(string)

  validation {
    condition     = length(var.client_cidrs) > 0 && alltrue([for c in var.client_cidrs : can(cidrhost(c, 0))])
    error_message = "client_cidrs must list at least one valid IPv4 CIDR."
  }
}

variable "base_url" {
  description = "Public URL of NETMapper (NETMAPPER_BASE_URL), for example https://netmapper.example.com. Used in password-reset links. Empty: the reset email is disabled."
  type        = string
  default     = ""
}

variable "backend_image" {
  description = <<-EOT
    Image reference for the NETMapper backend container, pinned by tag AND
    digest, for example
    "nx1x/netmapper-backend:0.1.0@sha256:<64 hex chars>".
    No default on purpose: a mutable tag such as :latest makes a deploy
    unreproducible and lets a changed upstream tag reach you silently.
    Copy the version and the digest from the release notes.
  EOT
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.backend_image))
    error_message = "backend_image must be pinned by digest."
  }
}

variable "frontend_image" {
  description = <<-EOT
    Image reference for the NETMapper frontend container, pinned by tag AND
    digest, for example
    "nx1x/netmapper-frontend:0.1.0@sha256:<64 hex chars>".
    No default on purpose: a mutable tag such as :latest makes a deploy
    unreproducible and lets a changed upstream tag reach you silently.
    Copy the version and the digest from the release notes.
  EOT
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.frontend_image))
    error_message = "frontend_image must be pinned by digest."
  }
}

variable "dockerhub_username" {
  description = "Docker Hub credential. Leave empty: the Core images are public."
  type        = string
  sensitive   = true
  default     = ""
}

variable "dockerhub_token" {
  description = "Docker Hub credential. Leave empty: the Core images are public."
  type        = string
  sensitive   = true
  default     = ""
}

variable "dns_servers" {
  description = "List of DNS server IPs for LXC container network configuration."
  type        = list(string)
  default     = ["1.1.1.1", "8.8.8.8"]
}

variable "lxc_unprivileged" {
  description = "Run LXC containers as unprivileged (recommended for security). Set to false only if Docker-in-LXC is required."
  type        = bool
  default     = true
}
