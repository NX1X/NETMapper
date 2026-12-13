variable "region" {
  description = "AWS region for all resources."
  type        = string
  default     = "us-east-1"
}

variable "cluster_name" {
  description = "Name of the EKS cluster."
  type        = string
  default     = "netmapper-eks"
}

variable "app_name" {
  description = "Short application name used as a prefix for resource names and tags."
  type        = string
  default     = "netmapper"
}

variable "environment" {
  description = "Deployment environment label (e.g. prod, staging, dev). Used in resource names and tags."
  type        = string
  default     = "prod"
}

variable "node_count" {
  description = "Desired number of worker nodes in the EKS managed node group."
  type        = number
  default     = 2
}

variable "node_size" {
  description = "EC2 instance type for EKS worker nodes."
  type        = string
  default     = "t3.medium"
}

variable "postgres_username" {
  description = "Master username for the RDS PostgreSQL instance."
  type        = string
  default     = "netmapper"
}

variable "postgres_password" {
  description = "Master password for the RDS PostgreSQL instance. Must meet RDS complexity requirements."
  type        = string
  sensitive   = true
}

variable "postgres_size" {
  description = "RDS instance class."
  type        = string
  default     = "db.t3.small"
}

variable "enable_acm" {
  description = "When true, provision an ACM certificate and an HTTPS listener on the ALB. Requires domain_name to be set."
  type        = bool
  default     = true
}

variable "domain_name" {
  description = "Fully-qualified domain name for the ACM certificate and ALB HTTPS listener (e.g. netmapper.example.com). Leave empty to skip ACM and HTTPS."
  type        = string
  default     = ""
}
