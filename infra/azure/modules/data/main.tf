resource "azurerm_postgresql_flexible_server" "main" {
  name                          = "psql-${var.name}"
  resource_group_name           = var.resource_group_name
  location                      = var.location
  version                       = var.postgres_version
  delegated_subnet_id           = var.postgres_subnet_id
  private_dns_zone_id           = var.postgres_private_dns_zone_id
  public_network_access_enabled = false
  administrator_login          = "kratossecadmin"
  administrator_password       = var.postgres_admin_password
  sku_name                      = var.postgres_sku_name
  storage_mb                    = var.postgres_storage_mb
  backup_retention_days         = var.postgres_backup_retention_days
  geo_redundant_backup_enabled  = false
  auto_grow_enabled             = true
  zone                          = var.postgres_zone
  tags                          = var.tags
  lifecycle { prevent_destroy = true }
}

resource "azurerm_postgresql_flexible_server_database" "app" {
  name      = "kratossec"
  server_id = azurerm_postgresql_flexible_server.main.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

resource "random_string" "suffix" {
  length  = 6
  lower   = true
  upper   = false
  numeric = true
  special = false
}

resource "azurerm_storage_account" "main" {
  name                            = substr(replace("st${var.name}${random_string.suffix.result}", "-", ""), 0, 24)
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = var.storage_replication_type
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  public_network_access_enabled   = false
  infrastructure_encryption_enabled = true
  blob_properties {
    versioning_enabled = true
    delete_retention_policy { days = 30 }
    container_delete_retention_policy { days = 30 }
  }
  network_rules { default_action = "Deny"
  bypass = ["AzureServices"] }
  tags = var.tags
  lifecycle { prevent_destroy = true }
}

resource "azurerm_storage_container" "evidence" {
  name                  = "kratossec-evidence-backups"
  storage_account_id    = azurerm_storage_account.main.id
  container_access_type = "private"
}

resource "azapi_resource" "managed_redis" {
  type      = "Microsoft.Cache/redisEnterprise@2025-04-01"
  name      = "redis-${var.name}"
  parent_id = var.resource_group_id
  location  = var.location
  body = {
    sku = { name = var.redis_sku_name }
    properties = {
      minimumTlsVersion = "1.2"
      highAvailability  = "Enabled"
      publicNetworkAccess = "Disabled"
    }
  }
  schema_validation_enabled = true
  response_export_values    = ["properties.hostName", "properties.provisioningState"]
  tags = var.tags
  lifecycle { prevent_destroy = true }
}

resource "azapi_resource" "managed_redis_database" {
  type      = "Microsoft.Cache/redisEnterprise/databases@2025-04-01"
  name      = "default"
  parent_id = azapi_resource.managed_redis.id
  body = {
    properties = {
      clientProtocol  = "Encrypted"
      clusteringPolicy = "EnterpriseCluster"
      evictionPolicy = "NoEviction"
      port            = 10000
    }
  }
  schema_validation_enabled = true
  response_export_values    = ["properties.provisioningState"]
}

resource "azurerm_private_dns_zone" "redis" {
  name                = "privatelink.redis.azure.net"
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "redis" {
  name                  = "pdns-${var.name}-redis"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.redis.name
  virtual_network_id    = var.vnet_id
  registration_enabled = false
}

resource "azurerm_private_endpoint" "redis" {
  name                = "pe-${var.name}-redis"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.private_endpoint_subnet_id
  private_service_connection {
    name                           = "psc-${var.name}-redis"
    private_connection_resource_id = azapi_resource.managed_redis.id
    is_manual_connection           = false
    subresource_names              = ["redisEnterprise"]
  }
  private_dns_zone_group {
    name                 = "redis-private-dns"
    private_dns_zone_ids = [azurerm_private_dns_zone.redis.id]
  }
  depends_on = [azapi_resource.managed_redis_database]
  tags = var.tags
}

resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = var.resource_group_name
  tags                = var.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  name                  = "pdns-${var.name}-blob"
  resource_group_name   = var.resource_group_name
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = var.vnet_id
  registration_enabled = false
}

resource "azurerm_private_endpoint" "blob" {
  name                = "pe-${var.name}-blob"
  location            = var.location
  resource_group_name = var.resource_group_name
  subnet_id           = var.private_endpoint_subnet_id
  private_service_connection {
    name                           = "psc-${var.name}-blob"
    private_connection_resource_id = azurerm_storage_account.main.id
    is_manual_connection           = false
    subresource_names              = ["blob"]
  }
  private_dns_zone_group {
    name                 = "blob-private-dns"
    private_dns_zone_ids = [azurerm_private_dns_zone.blob.id]
  }
  tags = var.tags
}
