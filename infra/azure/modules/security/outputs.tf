output "key_vault_id" { value = azurerm_key_vault.main.id }
output "key_vault_uri" { value = azurerm_key_vault.main.vault_uri }
output "workload_identity_client_id" { value = azurerm_user_assigned_identity.workload.client_id }
output "workload_identity_principal_id" { value = azurerm_user_assigned_identity.workload.principal_id }

output "workload_identity_id" { value = azurerm_user_assigned_identity.workload.id }
