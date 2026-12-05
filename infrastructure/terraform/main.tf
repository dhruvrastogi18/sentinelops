terraform {
  required_version = ">= 1.0"
}

locals {
  project_name = var.project_name
  environment  = var.environment
  location     = var.location

  common_tags = {
    Project     = local.project_name
    Environment = local.environment
    ManagedBy   = "Terraform"
  }
}

provider "azurerm" {
  features {}

  subscription_id = var.subscription_id
}