output "resource_group_name" { value = azurerm_resource_group.main.name }
output "vnet_id" { value = module.network.vnet_id }
output "postgres_fqdn" { value = module.data.postgres_fqdn }
output "postgres_private_dns_zone_id" { value = module.network.postgres_private_dns_zone_id }
output "redis_hostname" { value = module.data.redis_hostname }
output "storage_account_name" { value = module.data.storage_account_name }
output "storage_container_name" { value = module.data.storage_container_name }
output "key_vault_uri" { value = module.security.key_vault_uri }
output "workload_identity_client_id" { value = module.security.workload_identity_client_id }
output "workload_identity_principal_id" { value = module.security.workload_identity_principal_id }
output "deployment_note" { value = "Attach this identity to the selected runtime. Inject DB/Redis credentials using Doppler or Key Vault; no credentials are output by Terraform." }

output "redis_database_id" { value = module.data.redis_database_id }

output "workload_identity_id" { value = module.security.workload_identity_id }
