variable "project_id" {
  description = "GCP project ID. The project must exist before running this module."
  type        = string
}

variable "region" {
  description = "GCP region for all resources."
  type        = string
  default     = "us-central1"
}

variable "cluster_name" {
  description = "Name of the GKE cluster."
  type        = string
  default     = "netmapper-gke"
}

variable "app_name" {
  description = "Short application name used as a prefix for resource names and labels."
  type        = string
  default     = "netmapper"
}

variable "enable_autopilot" {
  description = "When true, provisions a GKE Autopilot cluster. When false, provisions a GKE Standard cluster with a 2-node e2-medium pool."
  type        = bool
  default     = true
}

variable "postgres_password" {
  description = "Password for the Cloud SQL PostgreSQL user 'netmapper'. Must meet Cloud SQL complexity requirements."
  type        = string
  sensitive   = true
}

variable "postgres_tier" {
  description = "Cloud SQL machine tier. Applies in both cluster modes (Autopilot and Standard). Shared-core tiers such as db-f1-micro need the Cloud SQL Enterprise edition, which the module sets."
  type        = string
  default     = "db-f1-micro"
}
