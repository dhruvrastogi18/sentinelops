terraform {
  required_version = ">= 1.0"
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

locals {
  project_name = var.project_name
  environment  = var.environment

  resource_group_name = "${local.project_name}-${local.environment}-rg"

  common_tags = {
    Project     = local.project_name
    Environment = local.environment
    ManagedBy   = "Terraform"
  }
}

resource "azurerm_resource_group" "main" {
  name     = local.resource_group_name
  location = "northeurope"

  tags = local.common_tags
}