output "postgres_fqdn" { value = azurerm_postgresql_flexible_server.main.fqdn }
output "redis_hostname" { value = try(azapi_resource.managed_redis.output.properties.hostName, "") }
output "storage_account_id" { value = azurerm_storage_account.main.id }
output "storage_account_name" { value = azurerm_storage_account.main.name }
output "storage_container_id" { value = azurerm_storage_container.evidence.id }
output "storage_container_name" { value = azurerm_storage_container.evidence.name }

output "redis_database_id" { value = azapi_resource.managed_redis_database.id }
