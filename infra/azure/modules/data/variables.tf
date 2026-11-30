variable "name" { type = string }
variable "location" { type = string }
variable "resource_group_name" { type = string }
variable "resource_group_id" { type = string }
variable "postgres_subnet_id" { type = string }
variable "private_endpoint_subnet_id" { type = string }
variable "postgres_private_dns_zone_id" { type = string }
variable "postgres_version" { type = string }
variable "postgres_zone" {
  type    = string
  default = null
}
variable "postgres_sku_name" { type = string }
variable "postgres_storage_mb" { type = number }
variable "postgres_backup_retention_days" { type = number }
variable "redis_sku_name" { type = string }
variable "storage_replication_type" { type = string }
variable "tags" { type = map(string) }

variable "postgres_admin_password" {
  type      = string
  sensitive = true
}

variable "vnet_id" { type = string }
