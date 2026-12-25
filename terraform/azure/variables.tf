variable "subscription_id" {
  description = "Azure Subscription ID. Must match the subscription you are logged into with 'az login'."
  type        = string
}

variable "location" {
  description = "Azure region for all resources."
  type        = string
  default     = "eastus"
}

variable "resource_group_name" {
  description = "Name of the Azure Resource Group to create."
  type        = string
  default     = "netmapper-rg"
}

variable "app_name" {
  description = "Short application name used as a prefix for most resource names."
  type        = string
  default     = "netmapper"
}

variable "environment" {
  description = "Deployment environment label (e.g. prod, staging, dev). Used in resource names and tags."
  type        = string
  default     = "prod"
}

variable "postgres_admin_password" {
  description = "Password for the PostgreSQL Flexible Server admin user. Must meet Azure complexity requirements (12+ chars, upper, lower, digit, special)."
  type        = string
  sensitive   = true
}

variable "postgres_admin_username" {
  description = "Admin username for the PostgreSQL Flexible Server."
  type        = string
  default     = "netmapperadmin"
}

variable "postgres_sku" {
  description = "PostgreSQL Flexible Server SKU name, with the tier prefix (B_, GP_ or MO_), for example B_Standard_B2s."
  type        = string
  default     = "B_Standard_B2s"
}

variable "postgres_storage_mb" {
  description = "PostgreSQL storage size in megabytes."
  type        = number
  default     = 32768
}

variable "app_service_sku" {
  description = "App Service Plan SKU name."
  type        = string
  default     = "P1v2"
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
  description = "Password for the PostgreSQL owner role netmapper_owner (owns the schema, runs the migrations). The bootstrap in README.md creates the role with it. Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.postgres_owner_password) >= 16
    error_message = "postgres_owner_password must be at least 16 characters."
  }
}

variable "postgres_app_password" {
  description = "Password for the PostgreSQL runtime role netmapper_app (data access only, no CREATE or DROP). The backend connects as this role. Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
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

variable "forwarded_allow_ips" {
  description = "NETMAPPER_FORWARDED_ALLOW_IPS: addresses or CIDRs that uvicorn trusts for X-Forwarded-For. Set it to the address range of whatever proxies requests to the backend. Never \"*\"."
  type        = string
  default     = "127.0.0.1"

  validation {
    condition     = !strcontains(var.forwarded_allow_ips, "*")
    error_message = "forwarded_allow_ips must not contain \"*\": any client could then forge its IP address."
  }

  # Same rule as backend/docker-entrypoint.sh: no 0.0.0.0 or :: (any
  # prefix), no IPv4 prefix shorter than /8, no IPv6 prefix shorter than /16.
  validation {
    condition = alltrue([
      for e in [for raw in split(",", var.forwarded_allow_ips) : replace(raw, "/\\s+/", "")] : e == "" || (
        length(regexall("^[0.]+$", split("/", e)[0])) == 0 &&
        length(regexall("^[0:]+$", split("/", e)[0])) == 0 &&
        (length(split("/", e)) == 1 || (
          length(split("/", e)) == 2 &&
          try(tonumber(regex("^[0-9]+$", split("/", e)[1])), -1) >= (strcontains(e, ":") ? 16 : 8)
        ))
      )
    ])
    error_message = "forwarded_allow_ips trusts too many addresses: 0.0.0.0, ::, an IPv4 prefix shorter than /8, an IPv6 prefix shorter than /16 and an invalid prefix are refused. List the proxy addresses or CIDRs."
  }
}
