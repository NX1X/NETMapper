# -----------------------------------------------------------------------------
# NETMapper - DigitalOcean starter Terraform module
# STARTER TEMPLATE - review and harden before production use.
#
# Workloads:
#   - Backend: the repository Helm chart (helm/netmapper), released with
#     fullnameOverride = "backend" and service.port = 8000, so the cluster
#     has a Service `backend:8000`.
#   - Frontend: a plain Deployment + LoadBalancer Service. The image runs
#     nginx-unprivileged on port 8080 and proxies the API paths to
#     `backend:8000` in the same namespace.
# -----------------------------------------------------------------------------

locals {
  namespace = "default"

  # Image references are "<repository>:<tag>@sha256:<digest>". Split on the
  # LAST ":" before the "@", so a registry with a port also works.
  backend_image_parts = regex("^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$", var.backend_image)
  backend_repository  = local.backend_image_parts[0]
  backend_tag         = local.backend_image_parts[1]
  backend_digest      = local.backend_image_parts[2]

  # Docker Hub credentials are optional: the Core images are public.
  use_pull_secret = nonsensitive(var.dockerhub_username != "" && var.dockerhub_token != "")
  pull_secrets    = local.use_pull_secret ? [{ name = "dockerhub-pull-secret" }] : []

  frontend_labels = {
    "app.kubernetes.io/name"     = "netmapper-frontend"
    "app.kubernetes.io/instance" = var.app_name
  }
}

# --- DOKS cluster -----------------------------------------------------------

# Pick the newest DOKS version that matches the prefix (or the newest
# version when the prefix is empty). DOKS needs a full version slug.
data "digitalocean_kubernetes_versions" "main" {
  version_prefix = var.k8s_version_prefix != "" ? var.k8s_version_prefix : null
}

resource "digitalocean_kubernetes_cluster" "main" {
  name    = var.cluster_name
  region  = var.region
  version = data.digitalocean_kubernetes_versions.main.latest_version

  node_pool {
    name       = "${var.cluster_name}-pool"
    size       = var.node_size
    node_count = var.node_count

    labels = {
      app = var.app_name
    }
  }

  tags = [var.app_name, "terraform"]
}

# --- Managed PostgreSQL 18 --------------------------------------------------
#
# PostgreSQL 18, like Compose and Helm. DigitalOcean offers 18 for new
# clusters (Standard Edition until 2030-05-07):
# https://docs.digitalocean.com/products/databases/version-support-policy/
# The pinned provider (2.109.0) upgrades a cluster that an older module
# created on 16 in place. Back it up first (see README.md).

resource "digitalocean_database_cluster" "postgres" {
  name       = "${var.app_name}-postgres"
  engine     = "pg"
  version    = "18"
  size       = var.postgres_size
  region     = var.region
  node_count = 1

  tags = [var.app_name, "terraform"]
}

resource "digitalocean_database_db" "netmapper" {
  cluster_id = digitalocean_database_cluster.postgres.id
  name       = var.postgres_db_name
}

# Two database users, no superuser for the app:
#   - owner: owns the schema and runs the migrations (alembic).
#   - app:   the runtime role, data access only (SELECT, INSERT, UPDATE,
#            DELETE on tables; USAGE, SELECT on sequences).
# The provider creates the users and their passwords. It cannot set
# ownership or grants, so run the one-time bootstrap in README.md
# (deploy/postgres-init/netmapper-roles.psql and netmapper-grants.psql)
# before the backend can start.
resource "digitalocean_database_user" "owner" {
  cluster_id = digitalocean_database_cluster.postgres.id
  name       = var.postgres_owner_user
}

resource "digitalocean_database_user" "app" {
  cluster_id = digitalocean_database_cluster.postgres.id
  name       = var.postgres_app_user
}

# Restrict database access to the DOKS cluster.
# DigitalOcean Managed Databases support a trusted-sources firewall.
resource "digitalocean_database_firewall" "postgres" {
  cluster_id = digitalocean_database_cluster.postgres.id

  rule {
    type  = "k8s"
    value = digitalocean_kubernetes_cluster.main.id
  }
}

# --- Spaces bucket for SBOM artifacts ---------------------------------------
# Needs Spaces access keys: export SPACES_ACCESS_KEY_ID and
# SPACES_SECRET_ACCESS_KEY before apply (see README.md).

resource "digitalocean_spaces_bucket" "sbom" {
  name   = var.spaces_bucket_name
  region = var.region
  acl    = "private"
}

# --- Docker Hub image pull secret (optional) ---------------------------------

resource "kubernetes_secret_v1" "dockerhub" {
  count = local.use_pull_secret ? 1 : 0

  metadata {
    name      = "dockerhub-pull-secret"
    namespace = local.namespace
  }

  type = "kubernetes.io/dockerconfigjson"

  data = {
    ".dockerconfigjson" = jsonencode({
      auths = {
        "https://index.docker.io/v1/" = {
          username = var.dockerhub_username
          password = var.dockerhub_token
          auth     = base64encode("${var.dockerhub_username}:${var.dockerhub_token}")
        }
      }
    })
  }

  depends_on = [digitalocean_kubernetes_cluster.main]
}

# --- NETMapper Secrets (keys the Helm chart expects) --------------------------

# externalDatabase.existingSecret: key `database-url` is the runtime role
# (DATABASE_URL), key `database-migration-url` is the owner role
# (DATABASE_MIGRATION_URL, used only for the migrations).
resource "kubernetes_secret_v1" "database" {
  metadata {
    name      = "netmapper-db"
    namespace = local.namespace
  }

  data = {
    "database-url" = join("", [
      "postgresql+psycopg://",
      urlencode(digitalocean_database_user.app.name),
      ":",
      urlencode(digitalocean_database_user.app.password),
      "@",
      digitalocean_database_cluster.postgres.private_host,
      ":",
      tostring(digitalocean_database_cluster.postgres.port),
      "/",
      digitalocean_database_db.netmapper.name,
      "?sslmode=require"
    ])
    "database-migration-url" = join("", [
      "postgresql+psycopg://",
      urlencode(digitalocean_database_user.owner.name),
      ":",
      urlencode(digitalocean_database_user.owner.password),
      "@",
      digitalocean_database_cluster.postgres.private_host,
      ":",
      tostring(digitalocean_database_cluster.postgres.port),
      "/",
      digitalocean_database_db.netmapper.name,
      "?sslmode=require"
    ])
  }

  depends_on = [digitalocean_kubernetes_cluster.main]
}

# secrets.existingSecret: keys `encryption-key`, `jwt-secret` and
# `metrics-token` (bearer token for /metrics; the chart requires it).
resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = "netmapper-secrets"
    namespace = local.namespace
  }

  data = {
    "encryption-key" = var.netmapper_encryption_key
    "jwt-secret"     = var.netmapper_jwt_secret
    "metrics-token"  = var.netmapper_metrics_token
  }

  depends_on = [digitalocean_kubernetes_cluster.main]
}

# --- Backend: repository Helm chart -------------------------------------------

resource "helm_release" "backend" {
  name      = var.app_name
  chart     = "${path.module}/../../helm/netmapper"
  namespace = local.namespace

  # The backend is ready only after the database bootstrap in README.md
  # (ownership and grants for the two roles). Do not block the apply on it.
  wait = false

  values = [yamlencode({
    # The frontend nginx proxies to `backend:8000`: name the Service
    # `backend` and serve it on port 8000.
    fullnameOverride = "backend"
    image = {
      repository  = local.backend_repository
      tag         = local.backend_tag
      digest      = local.backend_digest
      pullSecrets = local.pull_secrets
    }
    externalDatabase = {
      existingSecret = kubernetes_secret_v1.database.metadata[0].name
    }
    secrets = {
      existingSecret = kubernetes_secret_v1.app.metadata[0].name
    }
    service = {
      type       = "ClusterIP"
      port       = 8000
      targetPort = 8000
    }
    # Scheduled scans are on by default, so the module does not set
    # NETMAPPER_SCHEDULER_ENABLED.
    env = {
      NETMAPPER_ENV           = "production"
      NETMAPPER_COOKIE_SECURE = tostring(var.cookie_secure)
    }
    # Public URL of the app, used in password-reset links
    # (NETMAPPER_BASE_URL). Empty: the reset email is disabled.
    baseUrl = var.base_url
    # uvicorn trusts X-Forwarded-For only from these addresses
    # (NETMAPPER_FORWARDED_ALLOW_IPS), here the frontend nginx Pods.
    forwardedAllowIps = var.forwarded_allow_ips
  })]

  depends_on = [
    kubernetes_secret_v1.dockerhub,
    digitalocean_database_firewall.postgres,
  ]
}

# --- Frontend: Deployment + LoadBalancer Service ------------------------------

resource "kubernetes_deployment_v1" "frontend" {
  metadata {
    name      = "frontend"
    namespace = local.namespace
    labels    = local.frontend_labels
  }

  spec {
    replicas = 1

    selector {
      match_labels = local.frontend_labels
    }

    template {
      metadata {
        labels = local.frontend_labels
      }

      spec {
        dynamic "image_pull_secrets" {
          for_each = local.pull_secrets
          content {
            name = image_pull_secrets.value.name
          }
        }

        container {
          name  = "frontend"
          image = var.frontend_image # full reference, pinned by digest

          port {
            name           = "http"
            container_port = 8080
          }

          readiness_probe {
            http_get {
              path = "/"
              port = 8080
            }
            initial_delay_seconds = 5
            period_seconds        = 10
          }

          liveness_probe {
            http_get {
              path = "/"
              port = 8080
            }
            initial_delay_seconds = 15
            period_seconds        = 30
          }

          resources {
            requests = {
              cpu    = "50m"
              memory = "64Mi"
            }
            limits = {
              cpu    = "500m"
              memory = "256Mi"
            }
          }

          security_context {
            run_as_non_root            = true
            allow_privilege_escalation = false
          }
        }
      }
    }
  }

  # nginx resolves `backend` at start, so the backend Service must exist.
  depends_on = [helm_release.backend]
}

# The DOKS cloud-controller-manager creates a DigitalOcean Load Balancer for
# this Service: public port 80 -> container port 8080.
resource "kubernetes_service_v1" "frontend" {
  metadata {
    name      = "frontend"
    namespace = local.namespace
    labels    = local.frontend_labels
  }

  spec {
    type     = "LoadBalancer"
    selector = local.frontend_labels

    port {
      name        = "http"
      port        = 80
      target_port = 8080
      protocol    = "TCP"
    }
  }

  wait_for_load_balancer = true
}
