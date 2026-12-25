# NETMapper - Oracle Cloud Infrastructure (OCI) starter module
#
# STARTER TEMPLATE - not an OCI Landing Zone or CIS-hardened baseline.
# Production deployments should harden this configuration as noted in
# the "Production hardening" section of README.md.
#
# What this module provisions:
#   - VCN + 2 subnets (private: nodes + DB; public: Kubernetes API endpoint
#     and the load balancers that OKE creates for LoadBalancer Services)
#   - OKE cluster + node pool
#   - OCI Database with PostgreSQL, major version var.postgres_major_version
#     (default 18; private endpoint)
#   - OCI Vault + 2 secrets (NETMAPPER_ENCRYPTION_KEY, NETMAPPER_JWT_SECRET)
#   - OCIR (Container Registry) repos for backend + frontend
#
# Prerequisites:
#   - OCI CLI configured: oci setup config
#     OR instance principal: OCI_CLI_AUTH=instance_principal
#   - Terraform 1.x, 1.15 or later, on PATH

locals {
  prefix = var.app_name
  tags = {
    "application" = var.app_name
    "managed_by"  = "terraform"
  }
}

# ---------------------------------------------------------------------------
# VCN + subnets
# ---------------------------------------------------------------------------

resource "oci_core_vcn" "main" {
  compartment_id = var.compartment_ocid
  cidr_block     = "10.0.0.0/16"
  display_name   = "${local.prefix}-vcn"
  dns_label      = replace(local.prefix, "-", "")

  freeform_tags = local.tags
}

resource "oci_core_internet_gateway" "main" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${local.prefix}-igw"
  enabled        = true

  freeform_tags = local.tags
}

resource "oci_core_nat_gateway" "main" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${local.prefix}-nat"

  freeform_tags = local.tags
}

resource "oci_core_route_table" "public" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${local.prefix}-rt-public"

  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.main.id
  }

  freeform_tags = local.tags
}

resource "oci_core_route_table" "private" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${local.prefix}-rt-private"

  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_nat_gateway.main.id
  }

  freeform_tags = local.tags
}

# Security list for public subnet (allow inbound HTTP/HTTPS for LB)
resource "oci_core_security_list" "public" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${local.prefix}-sl-public"

  freeform_tags = local.tags

  ingress_security_rules {
    protocol    = "6" # TCP
    source      = "0.0.0.0/0"
    description = "Allow HTTP"
    tcp_options {
      min = 80
      max = 80
    }
  }

  ingress_security_rules {
    protocol    = "6" # TCP
    source      = "0.0.0.0/0"
    description = "Allow HTTPS"
    tcp_options {
      min = 443
      max = 443
    }
  }

  egress_security_rules {
    protocol    = "all"
    destination = "0.0.0.0/0"
  }
}

# Security list for private subnet (allow internal traffic)
resource "oci_core_security_list" "private" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.main.id
  display_name   = "${local.prefix}-sl-private"

  freeform_tags = local.tags

  ingress_security_rules {
    protocol    = "all"
    source      = "10.0.0.0/16"
    description = "Allow all intra-VCN traffic"
  }

  egress_security_rules {
    protocol    = "all"
    destination = "0.0.0.0/0"
  }
}

# Public subnet for OCI Load Balancer
resource "oci_core_subnet" "public" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.main.id
  cidr_block                 = "10.0.1.0/24"
  display_name               = "${local.prefix}-subnet-public"
  dns_label                  = "public"
  route_table_id             = oci_core_route_table.public.id
  security_list_ids          = [oci_core_security_list.public.id]
  prohibit_public_ip_on_vnic = false

  freeform_tags = local.tags
}

# Private subnet for OKE nodes + Autonomous Database
resource "oci_core_subnet" "private" {
  compartment_id             = var.compartment_ocid
  vcn_id                     = oci_core_vcn.main.id
  cidr_block                 = "10.0.2.0/24"
  display_name               = "${local.prefix}-subnet-private"
  dns_label                  = "private"
  route_table_id             = oci_core_route_table.private.id
  security_list_ids          = [oci_core_security_list.private.id]
  prohibit_public_ip_on_vnic = true

  freeform_tags = local.tags
}

# ---------------------------------------------------------------------------
# OKE cluster
# ---------------------------------------------------------------------------

resource "oci_containerengine_cluster" "main" {
  compartment_id     = var.compartment_ocid
  kubernetes_version = "v1.31.1"
  name               = var.cluster_name
  vcn_id             = oci_core_vcn.main.id

  endpoint_config {
    is_public_ip_enabled = true
    subnet_id            = oci_core_subnet.public.id
  }

  options {
    kubernetes_network_config {
      pods_cidr     = "10.244.0.0/16"
      services_cidr = "10.96.0.0/16"
    }
    service_lb_subnet_ids = [oci_core_subnet.public.id]
  }

  freeform_tags = local.tags
}

resource "oci_containerengine_node_pool" "main" {
  cluster_id         = oci_containerengine_cluster.main.id
  compartment_id     = var.compartment_ocid
  kubernetes_version = "v1.31.1"
  name               = "${var.cluster_name}-pool"

  node_shape = var.node_shape

  node_shape_config {
    ocpus         = var.node_ocpus
    memory_in_gbs = var.node_memory_gb
  }

  node_config_details {
    size = var.node_count

    placement_configs {
      availability_domain = data.oci_identity_availability_domains.main.availability_domains[0].name
      subnet_id           = oci_core_subnet.private.id
    }
  }

  node_source_details {
    source_type = "IMAGE"
    image_id    = data.oci_core_images.oke_node.images[0].id
  }

  freeform_tags = local.tags
}

data "oci_identity_availability_domains" "main" {
  compartment_id = var.tenancy_ocid
}

data "oci_core_images" "oke_node" {
  compartment_id           = var.compartment_ocid
  operating_system         = "Oracle Linux"
  operating_system_version = "8"
  shape                    = var.node_shape
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

# ---------------------------------------------------------------------------
# OCI Database with PostgreSQL
#
# NETMapper needs PostgreSQL. (An Autonomous Database is Oracle Database,
# not PostgreSQL, so it cannot be used.) OCI Database with PostgreSQL has
# no Always Free tier.
#
# db_version comes from var.postgres_major_version (default 18, the version
# of the Compose file and the Helm chart). In the pinned provider (8.29.0)
# db_version forces a new resource: changing it destroys the DB system and
# its data. Back up first; see README.md. The module sets no config_id, so
# OCI picks the default configuration for the selected version.
#
# The primary endpoint gets a fixed private IP in the private subnet, so the
# DATABASE_URL is known. The DB system creates the admin user. The app never
# connects as it: the bootstrap step in README.md creates the `netmapper`
# database, an owner role (migrations) and a runtime role (data access only).
# ---------------------------------------------------------------------------

resource "oci_psql_db_system" "main" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-postgres"
  db_version     = var.postgres_major_version

  shape                       = var.postgres_shape
  instance_ocpu_count         = var.postgres_ocpus
  instance_memory_size_in_gbs = var.postgres_memory_gb
  instance_count              = 1

  credentials {
    username = var.postgres_admin_username
    password_details {
      password_type = "PLAIN_TEXT"
      password      = var.postgres_admin_password
    }
  }

  network_details {
    subnet_id                      = oci_core_subnet.private.id
    primary_db_endpoint_private_ip = var.postgres_private_ip
  }

  storage_details {
    is_regionally_durable = true
    system_type           = "OCI_OPTIMIZED_STORAGE"
  }

  freeform_tags = local.tags
}

# ---------------------------------------------------------------------------
# OCI Vault + secrets
# ---------------------------------------------------------------------------

resource "oci_kms_vault" "main" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-vault"
  vault_type     = "DEFAULT"

  freeform_tags = local.tags
}

resource "oci_kms_key" "main" {
  compartment_id      = var.compartment_ocid
  display_name        = "${local.prefix}-key"
  management_endpoint = oci_kms_vault.main.management_endpoint

  key_shape {
    algorithm = "AES"
    length    = 32
  }

  freeform_tags = local.tags
}

resource "oci_vault_secret" "encryption_key" {
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.main.id
  key_id         = oci_kms_key.main.id
  secret_name    = "NETMAPPER_ENCRYPTION_KEY"
  description    = "Fernet key for NETMapper switch credential encryption. Losing this key makes all stored switch passwords unrecoverable."

  secret_content {
    content_type = "BASE64"
    # Placeholder - operator must update via OCI Console or CLI after apply:
    #   oci vault secret update-base64 --secret-id <ocid> --secret-content-content <base64-value>
    content = base64encode("OPERATOR_MUST_SET_THIS_VALUE")
  }

  freeform_tags = local.tags

  # The real value is set outside Terraform. Do not write the placeholder
  # back as a new secret version on later applies.
  lifecycle {
    ignore_changes = [secret_content]
  }
}

resource "oci_vault_secret" "jwt_secret" {
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.main.id
  key_id         = oci_kms_key.main.id
  secret_name    = "NETMAPPER_JWT_SECRET"
  description    = "JWT signing secret for NETMapper. Rotating this value invalidates all active sessions."

  secret_content {
    content_type = "BASE64"
    content      = base64encode("OPERATOR_MUST_SET_THIS_VALUE")
  }

  freeform_tags = local.tags

  # The real value is set outside Terraform. Do not write the placeholder
  # back as a new secret version on later applies.
  lifecycle {
    ignore_changes = [secret_content]
  }
}

# ---------------------------------------------------------------------------
# OCI Container Registry (OCIR)
# ---------------------------------------------------------------------------

resource "oci_artifacts_container_repository" "backend" {
  compartment_id = var.compartment_ocid
  display_name   = "netmapper-backend"
  is_public      = false

  freeform_tags = local.tags
}

resource "oci_artifacts_container_repository" "frontend" {
  compartment_id = var.compartment_ocid
  display_name   = "netmapper-frontend"
  is_public      = false

  freeform_tags = local.tags
}

# ---------------------------------------------------------------------------
# Load balancer
# ---------------------------------------------------------------------------
#
# Not created here. A load balancer built in Terraform would have no
# backends: nothing registers the frontend Pods with it. Instead, expose the
# frontend with a Kubernetes Service of type LoadBalancer (port 80 ->
# targetPort 8080). The OKE cloud-controller-manager then creates an OCI
# load balancer in the public subnet (service_lb_subnet_ids above) and keeps
# its backends up to date. See README.md.
