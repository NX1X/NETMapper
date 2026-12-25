# -----------------------------------------------------------------------------
# NETMapper - Linode (Akamai Cloud) starter Terraform module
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

# --- LKE cluster -------------------------------------------------------------

resource "linode_lke_cluster" "main" {
  label       = var.cluster_label
  region      = var.region
  k8s_version = var.k8s_version

  pool {
    type  = var.node_type
    count = var.node_count
  }

  tags = [var.app_name, "terraform"]
}

# --- Linode Managed PostgreSQL 18 --------------------------------------------
#
# PostgreSQL 18, like Compose and Helm. The engines API lists postgresql/18
# (GET https://api.linode.com/v4/databases/engines, checked 2026-12-25), and
# https://techdocs.akamai.com/cloud-computing/docs/database-engines-plans
# lists 15 to 18. The pinned provider (3.14.1) changes the version of a
# cluster that an older module created on 16 in place. Back it up first
# (see README.md).

resource "linode_database_postgresql_v2" "main" {
  label     = var.postgres_label
  region    = var.region
  type      = var.postgres_type
  engine_id = "postgresql/18"

  # Single node for default sizing; set cluster_size = 3 for HA.
  cluster_size = 1

  # Linode Managed Databases use an IP allow-list. It is required and
  # refuses 0.0.0.0/0. The LKE node IPs are not known before the cluster
  # exists, so add them after the first apply (see README.md).
  allow_list = var.postgres_allow_list

  # The provider cannot create a database or a user inside the cluster.
  # The bootstrap step in README.md creates the database and the two roles
  # (owner and runtime). The backend never connects as the root user.
}

# --- Linode Object Storage bucket for SBOM artifacts -------------------------

resource "linode_object_storage_bucket" "sbom" {
  region = var.object_storage_region
  label  = var.object_storage_bucket

  acl          = "private"
  cors_enabled = false
}

# --- Docker Hub pull secret (optional) ---------------------------------------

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

  depends_on = [linode_lke_cluster.main]
}

# --- NETMapper Secrets (keys the Helm chart expects) --------------------------

# externalDatabase.existingSecret: key `database-url` is the runtime role
# (DATABASE_URL), key `database-migration-url` is the owner role
# (DATABASE_MIGRATION_URL, used only for the migrations). The root user is
# never put in a Secret.
resource "kubernetes_secret_v1" "database" {
  metadata {
    name      = "netmapper-db"
    namespace = local.namespace
  }

  data = {
    "database-url" = join("", [
      "postgresql+psycopg://",
      urlencode(var.postgres_app_user),
      ":",
      urlencode(var.postgres_app_password),
      "@",
      linode_database_postgresql_v2.main.host_primary,
      ":",
      tostring(linode_database_postgresql_v2.main.port),
      "/",
      var.postgres_db_name,
      "?sslmode=require"
    ])
    "database-migration-url" = join("", [
      "postgresql+psycopg://",
      urlencode(var.postgres_owner_user),
      ":",
      urlencode(var.postgres_owner_password),
      "@",
      linode_database_postgresql_v2.main.host_primary,
      ":",
      tostring(linode_database_postgresql_v2.main.port),
      "/",
      var.postgres_db_name,
      "?sslmode=require"
    ])
  }

  depends_on = [linode_lke_cluster.main]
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

  depends_on = [linode_lke_cluster.main]
}

# --- Backend: repository Helm chart -------------------------------------------

resource "helm_release" "backend" {
  name      = var.app_name
  chart     = "${path.module}/../../helm/netmapper"
  namespace = local.namespace

  # The backend is ready only after the bootstrap step in README.md creates
  # the database and the two roles. Do not block the apply on it.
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

  depends_on = [kubernetes_secret_v1.dockerhub]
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

# The LKE cloud-controller-manager creates a Linode NodeBalancer for this
# Service: public port 80 -> container port 8080.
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
