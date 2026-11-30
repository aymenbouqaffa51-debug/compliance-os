locals {
  base = "${var.name_prefix}-${var.environment}"
  tags = merge({ application = "KratoSsec", environment = var.environment, managed_by = "terraform" }, var.tags)
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${local.base}"
  location = var.location
  tags     = local.tags
}

module "network" {
  source              = "./modules/network"
  name                = local.base
  location            = var.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

module "data" {
  source                     = "./modules/data"
  name                       = local.base
  location                   = var.location
  resource_group_name        = azurerm_resource_group.main.name
  resource_group_id           = azurerm_resource_group.main.id
  postgres_subnet_id          = module.network.postgres_subnet_id
  private_endpoint_subnet_id  = module.network.private_endpoint_subnet_id
  vnet_id                     = module.network.vnet_id
  postgres_private_dns_zone_id = module.network.postgres_private_dns_zone_id
  postgres_version            = var.postgres_version
  postgres_zone               = var.postgres_zone
  postgres_sku_name            = var.postgres_sku_name
  postgres_storage_mb          = var.postgres_storage_mb
  postgres_backup_retention_days = var.postgres_backup_retention_days
  redis_sku_name               = var.redis_sku_name
  storage_replication_type     = var.storage_replication_type
  postgres_admin_password      = var.postgres_admin_password
  tags                         = local.tags
  depends_on                   = [module.network]
}

module "security" {
  source              = "./modules/security"
  name                = local.base
  location            = var.location
  resource_group_name = azurerm_resource_group.main.name
  resource_group_id   = azurerm_resource_group.main.id
  private_endpoint_subnet_id = module.network.private_endpoint_subnet_id
  vnet_id             = module.network.vnet_id
  storage_account_id  = module.data.storage_account_id
  tags                = local.tags
}

resource "azurerm_role_assignment" "blob_writer" {
  scope                = module.data.storage_container_id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = module.security.workload_identity_principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_role_assignment" "key_vault_secrets_user" {
  scope                = module.security.key_vault_id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = module.security.workload_identity_principal_id
  principal_type       = "ServicePrincipal"
}

# The workload identity is explicitly registered as a Redis user. This cache is
# dedicated to rate-limit counters; Celery uses the isolated local broker service.
resource "azapi_resource" "redis_workload_access" {
  type      = "Microsoft.Cache/redisEnterprise/databases/accessPolicyAssignments@2025-07-01"
  name      = "kratossecworkload"
  parent_id = module.data.redis_database_id
  body = {
    properties = {
      accessPolicyName = "default"
      user = {
        objectId = module.security.workload_identity_principal_id
      }
    }
  }
  schema_validation_enabled = true
  response_export_values    = ["properties.provisioningState"]
}
