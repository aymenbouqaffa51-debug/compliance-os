variable "subscription_id" {
  type        = string
  description = "Azure subscription UUID"
  sensitive   = true
}
variable "name_prefix" {
  type    = string
  default = "kratossec"
  validation {
    condition     = can(regex("^[a-z0-9-]{3,16}$", var.name_prefix))
    error_message = "name_prefix must be 3-16 lowercase letters, digits or hyphens."
  }
}
variable "location" {
  type        = string
  description = "Approved Azure region matching customer residency commitments."
}
variable "environment" {
  type    = string
  default = "prod"
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be dev, staging or prod."
  }
}
variable "tags" { type = map(string)
  default = {} }
variable "postgres_version" { type = string
  default = "16" }
variable "postgres_zone" { type = string
  default = null
  description = "Optional availability zone; null lets Azure select a supported zone." }
variable "postgres_sku_name" { type = string
  default = "B_Standard_B1ms" }
variable "postgres_storage_mb" { type = number
  default = 32768 }
variable "postgres_backup_retention_days" {
  type    = number
  default = 14
  validation {
    condition     = var.postgres_backup_retention_days >= 7 && var.postgres_backup_retention_days <= 35
    error_message = "PostgreSQL backup retention must be 7-35 days."
  }
}
variable "redis_sku_name" {
  type        = string
  default     = "Balanced_B0"
  description = "Azure Managed Redis SKU; verify availability and price in selected region."
}
variable "storage_replication_type" {
  type    = string
  default = "ZRS"
  validation {
    condition     = contains(["LRS", "ZRS", "GRS", "GZRS"], var.storage_replication_type)
    error_message = "Unsupported storage replication type."
  }
}
variable "postgres_admin_password" {
  type        = string
  sensitive   = true
  description = "Injected via TF_VAR_postgres_admin_password from Doppler/secret manager; never commit."
}
