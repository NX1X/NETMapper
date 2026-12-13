variable "linode_token" {
  description = "Linode personal access token with read/write scopes for Kubernetes, Databases, NodeBalancers, and Object Storage. Never commit this value; pass via TF_VAR_linode_token or a tfvars file excluded from version control."
  type        = string
  sensitive   = true
}

variable "region" {
  description = "Linode region ID for all resources (e.g. us-east, eu-west, ap-south)."
  type        = string
  default     = "us-east"
}

variable "cluster_label" {
  description = "Label for the LKE (Linode Kubernetes Engine) cluster."
  type        = string
  default     = "netmapper-lke"
}

variable "k8s_version" {
  description = "Kubernetes version for the LKE cluster. Run 'linode-cli lke versions-list' to see available versions."
  type        = string
  default     = "1.31"
}

variable "node_count" {
  description = "Number of worker nodes in the default LKE node pool."
  type        = number
  default     = 2
}

variable "node_type" {
  description = "Linode plan type for each LKE worker node. Default gives 2 vCPUs + 4 GB RAM per node."
  type        = string
  default     = "g6-standard-2"
}

variable "postgres_type" {
  description = "Linode plan type for the Managed Database cluster nodes."
  type        = string
  default     = "g6-nanode-1"
}

variable "postgres_label" {
  description = "Label for the Linode Managed Database cluster."
  type        = string
  default     = "netmapper-postgres"
}

variable "postgres_db_name" {
  description = "Name of the PostgreSQL database that NETMapper uses. The module cannot create it: create it with the bootstrap step in README.md."
  type        = string
  default     = "netmapper"
}

variable "postgres_owner_user" {
  description = "PostgreSQL owner role. It owns the schema and runs the migrations (DATABASE_MIGRATION_URL). Created by the bootstrap step in README.md."
  type        = string
  default     = "netmapper_owner"
}

variable "postgres_owner_password" {
  description = "Password for the owner role. Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.postgres_owner_password) >= 16
    error_message = "postgres_owner_password must be at least 16 characters."
  }
}

variable "postgres_app_user" {
  description = "PostgreSQL runtime role that the backend connects as (DATABASE_URL). Data access only: no CREATE, no DROP. Created by the bootstrap step in README.md."
  type        = string
  default     = "netmapper_app"
}

variable "postgres_app_password" {
  description = "Password for the runtime role. Generate one, for example: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.postgres_app_password) >= 16
    error_message = "postgres_app_password must be at least 16 characters."
  }
}

variable "postgres_allow_list" {
  description = "Required. IP ranges (CIDR) allowed to reach the Managed PostgreSQL cluster: the LKE node IPs, plus your workstation for the bootstrap step. 0.0.0.0/0 and ::/0 are refused."
  type        = list(string)

  validation {
    condition     = length(var.postgres_allow_list) > 0 && alltrue([for c in var.postgres_allow_list : can(cidrhost(c, 0)) && !contains(["0.0.0.0/0", "::/0"], c)])
    error_message = "postgres_allow_list must list at least one valid CIDR, and must not contain 0.0.0.0/0 or ::/0."
  }
}

variable "base_url" {
  description = "Public URL of NETMapper (NETMAPPER_BASE_URL), for example https://netmapper.example.com. Used in password-reset links. Empty: the reset email is disabled."
  type        = string
  default     = ""
}

variable "forwarded_allow_ips" {
  description = "NETMAPPER_FORWARDED_ALLOW_IPS: addresses or CIDRs that uvicorn trusts for X-Forwarded-For. Set it to the LKE Pod CIDR (10.2.0.0/16 by default on LKE) so the real client IP reaches the audit log. Never \"*\"."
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

variable "object_storage_region" {
  description = "Linode Object Storage region for the SBOM bucket (for example us-east). Object Storage region IDs can differ from compute region IDs: check with 'linode-cli object-storage endpoints'."
  type        = string
  default     = "us-east"
}

variable "object_storage_bucket" {
  description = "Label for the Linode Object Storage bucket used for SBOM artifact storage. Must be unique per cluster."
  type        = string
  default     = "netmapper-sbom"
}

variable "app_name" {
  description = "Short application name used as a prefix for resource labels and Helm release names."
  type        = string
  default     = "netmapper"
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
  description = "Value for NETMAPPER_COOKIE_SECURE on the backend. Keep true when users reach NETMapper over HTTPS (TLS in front of the NodeBalancer). The NodeBalancer from this module serves plain HTTP on port 80; over plain HTTP, login fails unless this is false. Set false only for a short test."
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
