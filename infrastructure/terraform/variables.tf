variable "project_name" {
  description = "Name of the project"
  type        = string
  default     = "sentinelops"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "dev"
}

variable "location" {
  description = "Azure deployment region"
  type        = string
  default     = "belgiumcentral"
}

variable "subscription_id" {
  description = "Azure subscription ID"
  type        = string
  default     = null
  nullable    = true
}