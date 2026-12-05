output "project_name" {
  description = "Project name"
  value       = local.project_name
}

output "environment" {
  description = "Current environment"
  value       = local.environment
}

output "location" {
  description = "Target Azure region"
  value       = local.location
}

output "common_tags" {
  description = "Common resource tags"
  value       = local.common_tags
}