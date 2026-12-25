variable "do_token" {
  description = "DigitalOcean personal access token or OAuth token. Must have read + write scopes. Never commit this value; pass via TF_VAR_do_token or a tfvars file excluded from version control."
  type        = string
  sensitive   = true
}

variable "region" {
  description = "DigitalOcean region slug for all resources."
  type        = string
  default     = "nyc1"
}

variable "cluster_name" {
  description = "Name of the DOKS (DigitalOcean Kubernetes Service) cluster."
  type        = string
  default     = "netmapper-doks"
}

variable "k8s_version_prefix" {
  description = "DOKS version prefix, for example \"1.33.\". The module picks the newest DOKS version with this prefix. Empty means the newest available version. List versions with: doctl kubernetes options versions"
  type        = string
  default     = ""
}

variable "node_count" {
  description = "Number of worker nodes in the default DOKS node pool."
  type        = number
  default     = 2
}

variable "node_size" {
  description = "Droplet size slug for each DOKS worker node. Default gives 2 vCPUs + 4 GB RAM per node."
  type        = string
  default     = "s-2vcpu-4gb"
}

variable "postgres_size" {
  description = "DigitalOcean Managed Database cluster size slug for PostgreSQL 18."
  type        = string
  default     = "db-s-1vcpu-1gb"
}

variable "postgres_db_name" {
  description = "Name of the PostgreSQL database to create inside the managed cluster."
  type        = string
  default     = "netmapper"
}

variable "postgres_owner_user" {
  description = "PostgreSQL owner role. It owns the schema and runs the migrations (DATABASE_MIGRATION_URL)."
  type        = string
  default     = "netmapper_owner"
}

variable "postgres_app_user" {
  description = "PostgreSQL runtime role that the backend connects as (DATABASE_URL). Data access only: no CREATE, no DROP."
  type        = string
  default     = "netmapper_app"
}

variable "base_url" {
  description = "Public URL of NETMapper (NETMAPPER_BASE_URL), for example https://netmapper.example.com. Used in password-reset links. Empty: the reset email is disabled."
  type        = string
  default     = ""
}

variable "forwarded_allow_ips" {
  description = "NETMAPPER_FORWARDED_ALLOW_IPS: addresses or CIDRs that uvicorn trusts for X-Forwarded-For. Set it to the DOKS Pod CIDR (the cluster_subnet output) so the real client IP reaches the audit log. Never \"*\"."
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

variable "app_name" {
  description = "Short application name used as a prefix for resource names and Helm release names."
  type        = string
  default     = "netmapper"
}

variable "spaces_bucket_name" {
  description = "Name of the DigitalOcean Spaces bucket used for SBOM artifact storage. Must be globally unique within the region."
  type        = string
  default     = "netmapper-sbom"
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

variable "netmapper_metrics_token" {
  description = "Bearer token for GET /metrics (NETMAPPER_METRICS_TOKEN). The Helm chart requires it. Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.netmapper_metrics_token) >= 24
    error_message = "netmapper_metrics_token must be at least 24 characters."
  }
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
    condition     = can(regex("^(.+):([^:@/]+)@sha256:[0-9a-f]{64}$", var.backend_image))
    error_message = "backend_image must be <repository>:<tag>@sha256:<64 hex chars> (the Helm chart needs the repository, the tag and the digest)."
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

variable "cookie_secure" {
  description = "Value for NETMAPPER_COOKIE_SECURE on the backend. Keep true when users reach NETMapper over HTTPS (TLS in front of the load balancer). The load balancer from this module serves plain HTTP on port 80; over plain HTTP, login fails unless this is false. Set false only for a short test."
  type        = bool
  default     = true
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
