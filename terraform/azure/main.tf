# NETMapper - Azure starter module
#
# STARTER TEMPLATE - not an Azure-Verified Module.
# Production deployments should add:
#   - Private endpoints for PostgreSQL + Key Vault (disable public access)
#   - Customer-managed keys for storage encryption
#   - Azure Application Gateway with WAF policy in front of the App Service
#   - Azure Monitor diagnostic settings for all resources
#   - Azure Defender for PostgreSQL
#   - Private DNS zones for VNet-integrated resources
#   - State stored in Azure Blob Storage (see backend.tf.example)
#
# Prerequisites:
#   - Azure CLI: az login && az account set --subscription <id>
#   - Terraform 1.x, 1.15 or later, on PATH
#   - The subscription must have the following resource providers registered:
#       Microsoft.Web, Microsoft.DBforPostgreSQL, Microsoft.KeyVault,
#       Microsoft.Network, Microsoft.ManagedIdentity

locals {
  prefix = "${var.app_name}-${var.environment}"

  # Empty Docker Hub credentials mean "anonymous pull" (the Core images are
  # public). Pass null instead of "" so App Service does not try to log in.
  dockerhub_username = var.dockerhub_username != "" ? var.dockerhub_username : null
  dockerhub_token    = var.dockerhub_token != "" ? var.dockerhub_token : null

  tags = {
    application = var.app_name
    environment = var.environment
    managed_by  = "terraform"
  }
}

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------

data "azurerm_client_config" "current" {}

# ---------------------------------------------------------------------------
# Resource group
# ---------------------------------------------------------------------------

resource "azurerm_resource_group" "main" {
  name     = var.resource_group_name
  location = var.location
  tags     = local.tags
}

# ---------------------------------------------------------------------------
# Networking
# ---------------------------------------------------------------------------

resource "azurerm_virtual_network" "main" {
  name                = "${local.prefix}-vnet"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  address_space       = ["10.0.0.0/16"]
  tags                = local.tags
}

resource "azurerm_subnet" "main" {
  name                 = "${local.prefix}-subnet"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.0.1.0/24"]

  delegation {
    name = "postgresFlexibleServer"
    service_delegation {
      name    = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }

  service_endpoints = ["Microsoft.KeyVault"]
}

# Separate subnet for App Service VNet integration. The PostgreSQL subnet is
# delegated to PostgreSQL only, and the server has no public access, so the
# backend must reach it through the VNet.
resource "azurerm_subnet" "app" {
  name                 = "${local.prefix}-app-subnet"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.0.2.0/24"]

  delegation {
    name = "appServiceIntegration"
    service_delegation {
      name    = "Microsoft.Web/serverFarms"
      actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
    }
  }

  service_endpoints = ["Microsoft.KeyVault"]
}

resource "azurerm_network_security_group" "main" {
  name                = "${local.prefix}-nsg"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = local.tags

  security_rule {
    name                       = "AllowHttpInbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "80"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowHttpsInbound"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowEgressAll"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "main" {
  subnet_id                 = azurerm_subnet.main.id
  network_security_group_id = azurerm_network_security_group.main.id
}

# Private DNS zone required for PostgreSQL VNet integration
resource "azurerm_private_dns_zone" "postgres" {
  name                = "${local.prefix}.private.postgres.database.azure.com"
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "postgres" {
  name                  = "${local.prefix}-postgres-dns-link"
  private_dns_zone_name = azurerm_private_dns_zone.postgres.name
  resource_group_name   = azurerm_resource_group.main.name
  virtual_network_id    = azurerm_virtual_network.main.id
  tags                  = local.tags
}

# ---------------------------------------------------------------------------
# PostgreSQL Flexible Server 18
#
# PostgreSQL 18, like Compose and Helm. It is generally available for new
# servers (January 2026 maintenance release notes) and supported until
# 2030-11-14 (version policy):
# https://learn.microsoft.com/en-us/azure/postgresql/release-notes-maintenance/2026-january
# https://learn.microsoft.com/en-us/azure/postgresql/configure-maintain/concepts-version-policy
# The pinned provider (azurerm 4.81.0) upgrades a server that an older
# module created on 16 in place. Back it up first (see README.md).
# ---------------------------------------------------------------------------

resource "azurerm_postgresql_flexible_server" "main" {
  name                   = "${local.prefix}-postgres"
  resource_group_name    = azurerm_resource_group.main.name
  location               = azurerm_resource_group.main.location
  version                = "18"
  administrator_login    = var.postgres_admin_username
  administrator_password = var.postgres_admin_password

  sku_name   = var.postgres_sku
  storage_mb = var.postgres_storage_mb

  # VNet integration - disables public access
  delegated_subnet_id = azurerm_subnet.main.id
  private_dns_zone_id = azurerm_private_dns_zone.postgres.id

  backup_retention_days        = 7
  geo_redundant_backup_enabled = false

  tags = local.tags

  depends_on = [azurerm_private_dns_zone_virtual_network_link.postgres]
}

resource "azurerm_postgresql_flexible_server_database" "netmapper" {
  name      = "netmapper"
  server_id = azurerm_postgresql_flexible_server.main.id
  collation = "en_US.utf8"
  charset   = "utf8"
}

# ---------------------------------------------------------------------------
# Key Vault
# ---------------------------------------------------------------------------

resource "azurerm_key_vault" "main" {
  name                       = "${local.prefix}-kv"
  resource_group_name        = azurerm_resource_group.main.name
  location                   = azurerm_resource_group.main.location
  sku_name                   = "standard"
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  soft_delete_retention_days = 7
  purge_protection_enabled   = false # set true for production

  # Grant the Terraform principal full access to bootstrap secrets.
  # The backend App Service's managed-identity read access is granted by a
  # SEPARATE azurerm_key_vault_access_policy resource below, NOT an inline
  # access_policy block. This breaks the dependency cycle: an inline block
  # referencing azurerm_linux_web_app.backend made the key vault depend on
  # the backend, while the backend depends on the vault's vault_uri for its
  # @Microsoft.KeyVault app-setting references -> Terraform cycle error.
  access_policy {
    tenant_id = data.azurerm_client_config.current.tenant_id
    object_id = data.azurerm_client_config.current.object_id

    secret_permissions = [
      "Get", "List", "Set", "Delete", "Recover", "Backup", "Restore",
    ]
  }

  network_acls {
    default_action             = "Allow" # tighten to "Deny" + add VNet rule in prod
    bypass                     = "AzureServices"
    virtual_network_subnet_ids = [azurerm_subnet.main.id, azurerm_subnet.app.id]
  }

  tags = local.tags
}

# Grant the backend App Service managed identity read access to Key Vault
# secrets. Kept as a standalone resource (not an inline access_policy on the
# vault) so the vault does not depend on the backend. This resource depends on
# BOTH the vault and the backend, but neither depends on it -> no cycle.
resource "azurerm_key_vault_access_policy" "backend" {
  key_vault_id = azurerm_key_vault.main.id
  tenant_id    = data.azurerm_client_config.current.tenant_id
  object_id    = azurerm_linux_web_app.backend.identity[0].principal_id

  secret_permissions = ["Get", "List"]
}

# Store secrets in Key Vault
resource "azurerm_key_vault_secret" "encryption_key" {
  name         = "netmapper-encryption-key"
  value        = var.netmapper_encryption_key
  key_vault_id = azurerm_key_vault.main.id
}

resource "azurerm_key_vault_secret" "jwt_secret" {
  name         = "netmapper-jwt-secret"
  value        = var.netmapper_jwt_secret
  key_vault_id = azurerm_key_vault.main.id
}

# Docker Hub credentials are optional (the Core images are public). Store
# them only when they are set.
resource "azurerm_key_vault_secret" "dockerhub_username" {
  count        = nonsensitive(var.dockerhub_username != "") ? 1 : 0
  name         = "dockerhub-username"
  value        = var.dockerhub_username
  key_vault_id = azurerm_key_vault.main.id
}

resource "azurerm_key_vault_secret" "dockerhub_token" {
  count        = nonsensitive(var.dockerhub_token != "") ? 1 : 0
  name         = "dockerhub-token"
  value        = var.dockerhub_token
  key_vault_id = azurerm_key_vault.main.id
}

resource "azurerm_key_vault_secret" "postgres_password" {
  name         = "postgres-admin-password"
  value        = var.postgres_admin_password
  key_vault_id = azurerm_key_vault.main.id
}

# The two connection URLs the backend uses. The admin user is never one of
# them:
#   - database-url: the runtime role netmapper_app (DATABASE_URL). Data
#     access only: no CREATE, no DROP.
#   - database-migration-url: the owner role netmapper_owner
#     (DATABASE_MIGRATION_URL). Only the migrations use it.
# The roles themselves are created by the bootstrap in README.md.
resource "azurerm_key_vault_secret" "database_url" {
  name         = "netmapper-database-url"
  value        = "postgresql+psycopg://netmapper_app:${urlencode(var.postgres_app_password)}@${azurerm_postgresql_flexible_server.main.fqdn}:5432/netmapper?sslmode=require"
  key_vault_id = azurerm_key_vault.main.id
}

resource "azurerm_key_vault_secret" "database_migration_url" {
  name         = "netmapper-database-migration-url"
  value        = "postgresql+psycopg://netmapper_owner:${urlencode(var.postgres_owner_password)}@${azurerm_postgresql_flexible_server.main.fqdn}:5432/netmapper?sslmode=require"
  key_vault_id = azurerm_key_vault.main.id
}

# ---------------------------------------------------------------------------
# App Service Plan
# ---------------------------------------------------------------------------

resource "azurerm_service_plan" "main" {
  name                = "${local.prefix}-asp"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  os_type             = "Linux"
  sku_name            = var.app_service_sku
  tags                = local.tags
}

# ---------------------------------------------------------------------------
# Backend App Service
# ---------------------------------------------------------------------------

resource "azurerm_linux_web_app" "backend" {
  name                = "${local.prefix}-backend"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  service_plan_id     = azurerm_service_plan.main.id
  https_only          = true
  tags                = local.tags

  # Regional VNet integration, so the backend reaches the VNet-only
  # PostgreSQL server and its private DNS zone.
  virtual_network_subnet_id = azurerm_subnet.app.id

  # System-assigned managed identity for Key Vault access
  identity {
    type = "SystemAssigned"
  }

  site_config {
    always_on              = true
    vnet_route_all_enabled = true

    application_stack {
      # The full reference, pinned by digest: <repo>:<version>@sha256:<digest>
      docker_image_name        = var.backend_image
      docker_registry_url      = "https://index.docker.io"
      docker_registry_username = local.dockerhub_username
      docker_registry_password = local.dockerhub_token
    }
  }

  app_settings = {
    # Production mode: the backend refuses to start with missing or weak
    # secrets. The image sets it too; set it here so it stays visible.
    NETMAPPER_ENV = "production"

    # Database, as Key Vault references (see the two secrets above).
    # DATABASE_URL is the runtime role; DATABASE_MIGRATION_URL is the owner
    # role, used by the entrypoint for `alembic upgrade heads` only.
    DATABASE_URL           = "@Microsoft.KeyVault(SecretUri=${azurerm_key_vault.main.vault_uri}secrets/netmapper-database-url/)"
    DATABASE_MIGRATION_URL = "@Microsoft.KeyVault(SecretUri=${azurerm_key_vault.main.vault_uri}secrets/netmapper-database-migration-url/)"

    # Public URL of the app, used in password-reset links. Empty: the reset
    # email is disabled.
    NETMAPPER_BASE_URL = var.base_url
    # uvicorn trusts X-Forwarded-For only from these addresses. Never "*".
    NETMAPPER_FORWARDED_ALLOW_IPS = var.forwarded_allow_ips

    # Secrets - two options; pick one per deployment:
    #
    # Option A (default): Managed Identity + Key Vault references.
    # App Service resolves @Microsoft.KeyVault(...) references at runtime
    # using the app's managed identity. No secrets appear in the app
    # settings blade in plaintext.
    NETMAPPER_ENCRYPTION_KEY = "@Microsoft.KeyVault(SecretUri=${azurerm_key_vault.main.vault_uri}secrets/netmapper-encryption-key/)"
    NETMAPPER_JWT_SECRET     = "@Microsoft.KeyVault(SecretUri=${azurerm_key_vault.main.vault_uri}secrets/netmapper-jwt-secret/)"

    # Option B (AppRole): switch to HashiCorp Vault AppRole by setting:
    #   NETMAPPER_SECRETS_PROVIDER = "vault"
    #   NETMAPPER_VAULT_URL        = "https://vault.example.com:8200"
    #   NETMAPPER_VAULT_ROLE_ID    = "<role-id>"
    #   NETMAPPER_VAULT_SECRET_ID  = "<secret-id>"
    # Then remove the @Microsoft.KeyVault references above.
    # See backend/netmapper/secrets_provider.py for VaultSecretsProvider documentation.
    NETMAPPER_SECRETS_PROVIDER = "env"

    # The backend container listens on 8000.
    WEBSITES_PORT = "8000"
  }
}

# ---------------------------------------------------------------------------
# Frontend: not deployed by this module
# ---------------------------------------------------------------------------
#
# The frontend image (nginx-unprivileged, port 8080) proxies the API paths to
# the fixed host name `backend` on port 8000. Two App Services cannot reach
# each other under that name, so a frontend App Service would fail to start.
# VITE_API_URL does not help: Vite reads it only at build time. See README.md
# for the options.
