# NETMapper - GCP starter module
#
# STARTER TEMPLATE - not a Google Cloud Blueprint or Assured Workloads config.
# Production deployments should harden this configuration as noted in
# the "Production hardening" section of README.md.
#
# What this module provisions:
#   - VPC + 1 subnet (10.0.0.0/16)
#   - GKE Autopilot cluster (or GKE Standard 2-node e2-medium pool)
#   - Cloud SQL PostgreSQL 18 (private IP only)
#   - A reserved global static IP for the GKE Ingress (HTTPS load balancer)
#   - Secret Manager entries for NETMAPPER_ENCRYPTION_KEY + NETMAPPER_JWT_SECRET
#   - Artifact Registry repos: netmapper-backend + netmapper-frontend
#   - GKE Workload Identity binding for Secret Manager access
#
# Prerequisites (enable APIs before apply):
#   gcloud services enable \
#     container.googleapis.com \
#     sqladmin.googleapis.com \
#     secretmanager.googleapis.com \
#     artifactregistry.googleapis.com \
#     servicenetworking.googleapis.com \
#     compute.googleapis.com

locals {
  prefix = var.app_name
  labels = {
    application = var.app_name
    managed_by  = "terraform"
  }
}

# ---------------------------------------------------------------------------
# VPC + subnet
# ---------------------------------------------------------------------------

resource "google_compute_network" "main" {
  name                    = "${local.prefix}-vpc"
  auto_create_subnetworks = false
  project                 = var.project_id
}

resource "google_compute_subnetwork" "main" {
  name          = "${local.prefix}-subnet"
  ip_cidr_range = "10.0.0.0/16"
  region        = var.region
  network       = google_compute_network.main.id
  project       = var.project_id

  secondary_ip_range {
    range_name    = "pods"
    ip_cidr_range = "10.1.0.0/16"
  }

  secondary_ip_range {
    range_name    = "services"
    ip_cidr_range = "10.2.0.0/16"
  }
}

# Private Services Access for Cloud SQL
resource "google_compute_global_address" "private_services" {
  name          = "${local.prefix}-private-services-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.main.id
  project       = var.project_id
}

resource "google_service_networking_connection" "private_services" {
  network                 = google_compute_network.main.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_services.name]
}

# ---------------------------------------------------------------------------
# GKE cluster (Autopilot or Standard)
# ---------------------------------------------------------------------------

resource "google_container_cluster" "autopilot" {
  count    = var.enable_autopilot ? 1 : 0
  name     = var.cluster_name
  location = var.region
  project  = var.project_id

  enable_autopilot = true
  network          = google_compute_network.main.id
  subnetwork       = google_compute_subnetwork.main.id

  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }

  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }
}

resource "google_container_cluster" "standard" {
  count    = var.enable_autopilot ? 0 : 1
  name     = var.cluster_name
  location = var.region
  project  = var.project_id

  # Remove default node pool and manage it separately
  remove_default_node_pool = true
  initial_node_count       = 1

  network    = google_compute_network.main.id
  subnetwork = google_compute_subnetwork.main.id

  ip_allocation_policy {
    cluster_secondary_range_name  = "pods"
    services_secondary_range_name = "services"
  }

  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }
}

resource "google_container_node_pool" "standard" {
  count      = var.enable_autopilot ? 0 : 1
  name       = "${var.cluster_name}-pool"
  location   = var.region
  cluster    = google_container_cluster.standard[0].name
  node_count = 2
  project    = var.project_id

  node_config {
    machine_type = "e2-medium"
    disk_size_gb = 50
    disk_type    = "pd-standard"

    workload_metadata_config {
      mode = "GKE_METADATA"
    }

    oauth_scopes = [
      "https://www.googleapis.com/auth/cloud-platform",
    ]
  }
}

# ---------------------------------------------------------------------------
# Cloud SQL PostgreSQL 18 (private IP only)
#
# PostgreSQL 18, like Compose and Helm. Cloud SQL has it generally available
# from 2025-11-20, and it is the Cloud SQL default:
# https://docs.cloud.google.com/sql/docs/postgres/db-versions
# The pinned provider (google 7.46.2) does not force a new instance when
# database_version changes, so an instance that an older module created on
# 16 gets an in-place major version upgrade. Back it up first (README.md).
# ---------------------------------------------------------------------------

resource "google_sql_database_instance" "main" {
  name             = "${local.prefix}-postgres"
  database_version = "POSTGRES_18"
  region           = var.region
  project          = var.project_id

  deletion_protection = false # set true for production

  settings {
    tier              = var.postgres_tier
    edition           = "ENTERPRISE" # shared-core tiers are not available in ENTERPRISE_PLUS
    availability_type = "ZONAL"      # flip to REGIONAL for HA

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.main.id
    }

    backup_configuration {
      enabled    = true
      start_time = "03:00"
    }
  }

  depends_on = [google_service_networking_connection.private_services]
}

resource "google_sql_database" "netmapper" {
  name     = "netmapper"
  instance = google_sql_database_instance.main.name
  project  = var.project_id
}

# Admin user only. Cloud SQL makes every built-in user a member of
# cloudsqlsuperuser, so the app must not connect as it. The owner and
# runtime roles are created with SQL (README.md, "Database roles"):
# a built-in user from google_sql_user would get cloudsqlsuperuser too.
resource "google_sql_user" "netmapper" {
  name     = "netmapper"
  instance = google_sql_database_instance.main.name
  password = var.postgres_password
  project  = var.project_id
}

# ---------------------------------------------------------------------------
# Secret Manager
# ---------------------------------------------------------------------------

resource "google_secret_manager_secret" "encryption_key" {
  secret_id = "${local.prefix}-encryption-key"
  project   = var.project_id

  labels = local.labels

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "encryption_key" {
  secret      = google_secret_manager_secret.encryption_key.id
  secret_data = "OPERATOR_MUST_SET_THIS_VALUE"
  # After apply: gcloud secrets versions add <secret-id> --data-file=-

  # The real value is set outside Terraform. Do not write the placeholder
  # back on later applies.
  lifecycle {
    ignore_changes = [secret_data]
  }
}

resource "google_secret_manager_secret" "jwt_secret" {
  secret_id = "${local.prefix}-jwt-secret"
  project   = var.project_id

  labels = local.labels

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "jwt_secret" {
  secret      = google_secret_manager_secret.jwt_secret.id
  secret_data = "OPERATOR_MUST_SET_THIS_VALUE"
  # After apply: gcloud secrets versions add <secret-id> --data-file=-

  # The real value is set outside Terraform. Do not write the placeholder
  # back on later applies.
  lifecycle {
    ignore_changes = [secret_data]
  }
}

# ---------------------------------------------------------------------------
# Artifact Registry
# ---------------------------------------------------------------------------

resource "google_artifact_registry_repository" "backend" {
  location      = var.region
  repository_id = "netmapper-backend"
  format        = "DOCKER"
  project       = var.project_id
  labels        = local.labels
}

resource "google_artifact_registry_repository" "frontend" {
  location      = var.region
  repository_id = "netmapper-frontend"
  format        = "DOCKER"
  project       = var.project_id
  labels        = local.labels
}

# ---------------------------------------------------------------------------
# GKE Workload Identity for Secret Manager access
# ---------------------------------------------------------------------------

# Google Service Account that the Kubernetes workload impersonates
resource "google_service_account" "netmapper_workload" {
  account_id   = "${local.prefix}-workload-sa"
  display_name = "NETMapper workload identity SA"
  project      = var.project_id
}

# Grant it Secret Manager Secret Accessor on both secrets
resource "google_secret_manager_secret_iam_member" "encryption_key_accessor" {
  secret_id = google_secret_manager_secret.encryption_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.netmapper_workload.email}"
  project   = var.project_id
}

resource "google_secret_manager_secret_iam_member" "jwt_secret_accessor" {
  secret_id = google_secret_manager_secret.jwt_secret.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.netmapper_workload.email}"
  project   = var.project_id
}

# Allow the Kubernetes service account (default/netmapper) to impersonate the GSA
resource "google_service_account_iam_member" "workload_identity_binding" {
  service_account_id = google_service_account.netmapper_workload.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[default/netmapper]"
}

# ---------------------------------------------------------------------------
# Static IP for the HTTPS load balancer
# ---------------------------------------------------------------------------
#
# The GKE Ingress controller creates the HTTPS load balancer (URL map, proxy,
# forwarding rule, NEG backends) from a Kubernetes Ingress. A load balancer
# built here in Terraform would have no backends: GKE does not attach NEGs to
# a backend service it did not create. So this module reserves only the
# static IP. Reference it from the Ingress with the annotation
# kubernetes.io/ingress.global-static-ip-name (see README.md).
resource "google_compute_global_address" "lb" {
  name    = "${local.prefix}-lb-ip"
  project = var.project_id
}
