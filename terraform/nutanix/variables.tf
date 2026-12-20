# --- Server ------------------------------------------------------------------

variable "name" {
  description = "Name of the VM, also its host name."
  type        = string
  default     = "netmapper"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,40}[a-z0-9]$", var.name))
    error_message = "name must be 2 to 42 characters: lower-case letters, digits and hyphens, not at the start or end."
  }
}

variable "cluster_uuid" {
  description = "UUID of the Nutanix cluster (Prism Element, as Prism Central lists it) that runs the VM."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.cluster_uuid))
    error_message = "cluster_uuid must be a UUID."
  }
}

variable "subnet_uuid" {
  description = "UUID of the AHV subnet for the VM's network interface."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.subnet_uuid))
    error_message = "subnet_uuid must be a UUID."
  }
}

variable "image_uuid" {
  description = "UUID of a Debian or Ubuntu cloud image (with cloud-init) that you uploaded to Prism Central, for example the Debian 12 generic cloud image or the Ubuntu 24.04 cloud image. bootstrap.sh refuses any other distribution."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.image_uuid))
    error_message = "image_uuid must be a UUID."
  }
}

variable "static_ip" {
  description = "Optional. A fixed IPv4 address for the VM, only on an AHV subnet with IP address management (IPAM) on. Empty: the subnet's DHCP or IPAM picks the address."
  type        = string
  default     = ""

  validation {
    condition     = var.static_ip == "" || can(cidrhost("${var.static_ip}/32", 0))
    error_message = "static_ip must be empty or one IPv4 address."
  }
}

variable "num_sockets" {
  description = "Number of vCPU sockets. NETMapper (PostgreSQL, backend, frontend) needs at least 2 vCPUs in total."
  type        = number
  default     = 2
}

variable "num_vcpus_per_socket" {
  description = "Number of vCPUs per socket."
  type        = number
  default     = 1
}

variable "memory_mib" {
  description = "Memory of the VM in MiB. At least 4096."
  type        = number
  default     = 4096

  validation {
    condition     = var.memory_mib >= 4096
    error_message = "memory_mib must be at least 4096."
  }
}

variable "disk_size_gb" {
  description = "Size of the system disk in GB. The disk is a clone of the image, grown to this size; cloud-init grows the root file system. Holds the OS, the images and the PostgreSQL data."
  type        = number
  default     = 40

  validation {
    condition     = var.disk_size_gb >= 20
    error_message = "disk_size_gb must be at least 20."
  }
}

# --- SSH ---------------------------------------------------------------------

variable "ssh_authorized_keys" {
  description = "SSH public keys for the default user of the image (debian or ubuntu). Password login over SSH is off."
  type        = list(string)

  validation {
    condition     = length(var.ssh_authorized_keys) > 0
    error_message = "ssh_authorized_keys needs at least one key: password login over SSH is off."
  }
}

# --- NETMapper images ----------------------------------------------------------

variable "backend_image" {
  description = <<-EOT
    Backend image, pinned by tag AND digest:
    "nx1x/netmapper-backend:<version>@sha256:<64 hex chars>".
    No default on purpose: a mutable tag such as :latest makes a deploy
    unreproducible and lets a changed upstream tag reach you silently.
    Copy the version and the digest from the release notes.
  EOT
  type        = string

  validation {
    condition     = can(regex("^nx1x/netmapper-backend:([^:@/]+)@sha256:[0-9a-f]{64}$", var.backend_image))
    error_message = "backend_image must be nx1x/netmapper-backend:<version>@sha256:<64 hex chars> (docker-compose.yml names that repository)."
  }
}

variable "frontend_image" {
  description = <<-EOT
    Frontend image, pinned by tag AND digest:
    "nx1x/netmapper-frontend:<version>@sha256:<64 hex chars>".
    The version must be the same as in backend_image.
  EOT
  type        = string

  validation {
    condition     = can(regex("^nx1x/netmapper-frontend:([^:@/]+)@sha256:[0-9a-f]{64}$", var.frontend_image))
    error_message = "frontend_image must be nx1x/netmapper-frontend:<version>@sha256:<64 hex chars> (docker-compose.yml names that repository)."
  }

  # docker-compose.yml uses one NETMAPPER_VERSION for both images.
  validation {
    # When either reference does not parse, the checks above report it.
    condition = try(
      regex("^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$", var.frontend_image)[1] == regex("^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$", var.backend_image)[1],
      true
    )
    error_message = "frontend_image and backend_image must have the same version tag."
  }
}

variable "postgres_image" {
  description = <<-EOT
    NETMapper database image, pinned by tag AND digest:
    "nx1x/netmapper-postgres:<version>@sha256:<64 hex chars>".
    The version must be the same as in backend_image.
  EOT
  type        = string

  validation {
    condition     = can(regex("^nx1x/netmapper-postgres:([^:@/]+)@sha256:[0-9a-f]{64}$", var.postgres_image))
    error_message = "postgres_image must be nx1x/netmapper-postgres:<version>@sha256:<64 hex chars> (docker-compose.yml names that repository)."
  }

  # docker-compose.yml uses one NETMAPPER_VERSION for all three images.
  validation {
    # When either reference does not parse, the checks above report it.
    condition = try(
      regex("^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$", var.postgres_image)[1] == regex("^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$", var.backend_image)[1],
      true
    )
    error_message = "postgres_image and backend_image must have the same version tag."
  }
}

# --- Secrets -----------------------------------------------------------------
#
# They go into /opt/netmapper/.env on the server, and the three database
# passwords also into connection URLs. So: URL-safe characters only, as
#   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# prints. Pass them with TF_VAR_* environment variables or an untracked
# tfvars file, never a committed one.

variable "postgres_superuser_password" {
  description = "Password for the PostgreSQL superuser (POSTGRES_PASSWORD). It stays inside the db container. URL-safe characters, at least 16."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{16,}$", var.postgres_superuser_password))
    error_message = "postgres_superuser_password must be at least 16 URL-safe characters (letters, digits, - and _)."
  }
}

variable "postgres_owner_password" {
  description = "Password for the owner role netmapper_owner (POSTGRES_OWNER_PASSWORD). It owns the schema and runs the migrations (DATABASE_MIGRATION_URL). URL-safe characters, at least 16."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{16,}$", var.postgres_owner_password))
    error_message = "postgres_owner_password must be at least 16 URL-safe characters (letters, digits, - and _)."
  }
}

variable "postgres_app_password" {
  description = "Password for the runtime role netmapper_app (POSTGRES_APP_PASSWORD) that the backend connects as (DATABASE_URL). Data access only. URL-safe characters, at least 16."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{16,}$", var.postgres_app_password))
    error_message = "postgres_app_password must be at least 16 URL-safe characters (letters, digits, - and _)."
  }
}

variable "netmapper_encryption_key" {
  description = "Fernet key that encrypts switch credentials at rest (NETMAPPER_ENCRYPTION_KEY). Losing it makes every stored secret unrecoverable: back it up. Generate with: python3 -c \"import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())\"."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{43}=$", var.netmapper_encryption_key))
    error_message = "netmapper_encryption_key must be a Fernet key: 44 characters of URL-safe base64, ending in =."
  }
}

variable "netmapper_jwt_secret" {
  description = "Secret that signs the session tokens (NETMAPPER_JWT_SECRET). Changing it ends all sessions. URL-safe characters, at least 32."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_=-]{32,}$", var.netmapper_jwt_secret))
    error_message = "netmapper_jwt_secret must be at least 32 URL-safe characters (letters, digits, -, _ and =)."
  }
}

# --- App settings ---------------------------------------------------------------

variable "domain_name" {
  description = "DNS name of NETMapper, for example netmapper.example.com. Set: the HTTPS overlay (docker-compose.https.yml) runs, with nginx and a Let's Encrypt certificate. Empty: plain HTTP on port 80."
  type        = string
  default     = ""

  validation {
    condition     = var.domain_name == "" || can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", var.domain_name))
    error_message = "domain_name must be empty or a lower-case DNS name, for example netmapper.example.com."
  }
}

variable "letsencrypt_email" {
  description = "Email address for Let's Encrypt (LETSENCRYPT_EMAIL). Used only with domain_name. Empty: certbot registers admin@<domain_name>."
  type        = string
  default     = ""

  validation {
    condition     = var.letsencrypt_email == "" || can(regex("^[^@\\s'\"$`\\\\]+@[^@\\s'\"$`\\\\]+$", var.letsencrypt_email))
    error_message = "letsencrypt_email must be empty or one email address."
  }
}

variable "base_url" {
  description = "Public URL of NETMapper (NETMAPPER_BASE_URL), used in password-reset links. Empty: https://<domain_name> when domain_name is set, else empty, which disables the reset email."
  type        = string
  default     = ""

  validation {
    condition     = var.base_url == "" || can(regex("^https?://[^\\s'\"$`\\\\]+$", var.base_url))
    error_message = "base_url must be empty or an http:// or https:// URL."
  }
}

variable "cookie_secure" {
  description = "NETMAPPER_COOKIE_SECURE. Keep true with HTTPS. Over plain HTTP (no domain_name), login works only with false: set false only on a trusted network."
  type        = bool
  default     = true
}

variable "server_names" {
  description = "NETMAPPER_SERVER_NAMES: space-separated DNS names that users type to reach the app over plain HTTP. Empty: only IP addresses work. Not needed with domain_name."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[A-Za-z0-9. -]*$", var.server_names))
    error_message = "server_names may hold only DNS names separated by spaces."
  }
}

variable "trusted_proxy" {
  description = "NETMAPPER_TRUSTED_PROXY: address or CIDR of your own reverse proxy in front of the frontend. The frontend then takes the client address from that proxy's X-Forwarded-For, and passes it on to the backend (which trusts only the frontend, NETMAPPER_FORWARDED_ALLOW_IPS in docker-compose.yml). Empty: no proxy is trusted. Not needed with domain_name."
  type        = string
  default     = ""

  validation {
    condition     = !strcontains(var.trusted_proxy, "*")
    error_message = "trusted_proxy must not contain \"*\": any client could then forge its IP address."
  }

  # The same rule as frontend/docker-entrypoint.d/05-netmapper-check-real-ip.sh
  # and backend/docker-entrypoint.sh: one entry, no 0.0.0.0 or ::, no IPv4
  # prefix shorter than /8, no IPv6 prefix shorter than /16.
  validation {
    condition = var.trusted_proxy == "" || (
      !strcontains(var.trusted_proxy, ",") &&
      length(regexall("^[0-9A-Fa-f:./]+$", var.trusted_proxy)) == 1 &&
      length(regexall("^[0.]+$", split("/", var.trusted_proxy)[0])) == 0 &&
      length(regexall("^[0:]+$", split("/", var.trusted_proxy)[0])) == 0 &&
      (length(split("/", var.trusted_proxy)) == 1 || (
        length(split("/", var.trusted_proxy)) == 2 &&
        try(tonumber(regex("^[0-9]+$", split("/", var.trusted_proxy)[1])), -1) >= (strcontains(var.trusted_proxy, ":") ? 16 : 8)
      ))
    )
    error_message = "trusted_proxy trusts too many addresses: one address or CIDR only; 0.0.0.0, ::, an IPv4 prefix shorter than /8, an IPv6 prefix shorter than /16 and an invalid prefix are refused."
  }
}
