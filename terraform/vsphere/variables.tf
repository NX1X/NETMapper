variable "app_name" {
  description = "Short application name used as a prefix for resource names (local.prefix in main.tf)."
  type        = string
  default     = "netmapper"
}

variable "vsphere_server" {
  description = "Hostname or IP of the vCenter Server (e.g. vcsa.example.com)."
  type        = string
}

variable "vsphere_user" {
  description = "vCenter administrator username (e.g. administrator@vsphere.local)."
  type        = string
}

variable "vsphere_password" {
  description = "vCenter administrator password."
  type        = string
  sensitive   = true
}

variable "vsphere_datacenter" {
  description = "Name of the vSphere datacenter object as it appears in the vCenter inventory."
  type        = string
}

variable "vsphere_cluster" {
  description = "Name of the vSphere cluster (compute resource) where VMs will be placed."
  type        = string
}

variable "vsphere_datastore" {
  description = "Name of the datastore where VM disks will be created."
  type        = string
}

variable "vsphere_network" {
  description = "Name of the VM network port group that all three VMs will be attached to."
  type        = string
}

variable "vm_template_name" {
  description = "Name of the pre-existing Debian 12 cloud-init-compatible template in the vCenter inventory. See README for how to build this template."
  type        = string
}

variable "backend_vm_cpu" {
  description = "Number of vCPUs for the netmapper-backend VM."
  type        = number
  default     = 2
}

variable "backend_vm_memory_mb" {
  description = "Memory in MB for the netmapper-backend VM."
  type        = number
  default     = 4096
}

variable "frontend_vm_cpu" {
  description = "Number of vCPUs for the netmapper-frontend VM."
  type        = number
  default     = 1
}

variable "frontend_vm_memory_mb" {
  description = "Memory in MB for the netmapper-frontend VM."
  type        = number
  default     = 2048
}

variable "postgres_vm_cpu" {
  description = "Number of vCPUs for the netmapper-postgres VM."
  type        = number
  default     = 2
}

variable "postgres_vm_memory_mb" {
  description = "Memory in MB for the netmapper-postgres VM."
  type        = number
  default     = 4096
}

variable "vm_disk_gb" {
  description = "OS disk size in GB for each VM. A separate data disk for PostgreSQL data is recommended for production (see README)."
  type        = number
  default     = 40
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

variable "base_url" {
  description = "Public URL of NETMapper (NETMAPPER_BASE_URL), for example https://netmapper.example.com. Used in password-reset links. Empty: the reset email is disabled."
  type        = string
  default     = ""
}

variable "netmapper_encryption_key" {
  description = "Fernet encryption key for switch credentials at rest (NETMAPPER_ENCRYPTION_KEY). Losing this key makes all stored switch passwords unrecoverable."
  type        = string
  sensitive   = true
}

variable "netmapper_jwt_secret" {
  description = "Secret used to sign NETMapper JWT tokens (NETMAPPER_JWT_SECRET). Changing this value invalidates all active sessions."
  type        = string
  sensitive   = true
}

variable "ssh_public_key" {
  description = "SSH public key to inject into all VMs via cloud-init for operator access."
  type        = string
}

variable "postgres_allowed_cidr" {
  description = "Required. CIDR that pg_hba.conf allows for the two NETMapper roles (over TLS only). PostgreSQL listens on all addresses of its VM, so keep this narrow: the backend VM address (/32) if you reserve it in DHCP, else the VM port group subnet. Must be /16 or narrower."
  type        = string

  validation {
    condition     = can(cidrhost(var.postgres_allowed_cidr, 0)) && tonumber(split("/", var.postgres_allowed_cidr)[1]) >= 16
    error_message = "postgres_allowed_cidr must be a valid IPv4 CIDR with a prefix of /16 or longer (for example 10.20.30.40/32). 0.0.0.0/0 and 10.0.0.0/8 are refused."
  }
}

variable "cookie_secure" {
  description = "Value for NETMAPPER_COOKIE_SECURE on the backend. Keep true when users reach NETMapper over HTTPS (a TLS reverse proxy in front of the frontend VM). The frontend VM itself serves plain HTTP on port 80; over plain HTTP, login fails unless this is false. Set false only on a trusted lab network."
  type        = bool
  default     = true
}
