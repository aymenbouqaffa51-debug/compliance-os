output "vnet_id" { value = azurerm_virtual_network.main.id }
output "postgres_subnet_id" { value = azurerm_subnet.postgres.id }
output "private_endpoint_subnet_id" { value = azurerm_subnet.private_endpoints.id }
output "postgres_private_dns_zone_id" { value = azurerm_private_dns_zone.postgres.id }
