output "backend_url" {
  description = "HTTPS URL of the NETMapper backend App Service (API only; this module does not deploy the frontend)."
  value       = "https://${azurerm_linux_web_app.backend.default_hostname}"
}

output "postgres_fqdn" {
  description = "Fully-qualified domain name of the PostgreSQL Flexible Server."
  value       = azurerm_postgresql_flexible_server.main.fqdn
}

output "key_vault_uri" {
  description = "URI of the Key Vault that stores NETMapper secrets."
  value       = azurerm_key_vault.main.vault_uri
}

output "resource_group_name" {
  description = "Name of the resource group containing all NETMapper resources."
  value       = azurerm_resource_group.main.name
}

output "vnet_id" {
  description = "Resource ID of the virtual network."
  value       = azurerm_virtual_network.main.id
}
