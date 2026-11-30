terraform {
  required_version = "= 1.17.2"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "= 5.15.0" }
    azapi   = { source = "Azure/azapi", version = "= 2.14.0" }
    random  = { source = "hashicorp/random", version = "= 3.9.1" }
  }
}

provider "azurerm" {
  features {}
  storage_use_azuread = true
  subscription_id = var.subscription_id
}

provider "azapi" {}
