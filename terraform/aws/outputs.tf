output "cluster_name" {
  description = "Name of the EKS cluster."
  value       = aws_eks_cluster.main.name
}

output "kubeconfig_command" {
  description = "AWS CLI command to update your local kubeconfig for this cluster."
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${aws_eks_cluster.main.name}"
}

output "alb_dns_name" {
  description = "DNS name of the Application Load Balancer. Create a CNAME (or Route 53 alias) record for domain_name pointing here."
  value       = aws_lb.main.dns_name
}

output "frontend_target_group_arn" {
  description = "ARN of the ALB target group for the frontend Pods (container port 8080). Use it in a TargetGroupBinding."
  value       = aws_lb_target_group.frontend.arn
}

output "rds_endpoint" {
  description = "RDS PostgreSQL endpoint (host:port). Only reachable from within the VPC private subnets."
  value       = aws_db_instance.main.endpoint
}

output "ecr_backend_uri" {
  description = "ECR repository URI for the NETMapper backend image."
  value       = aws_ecr_repository.backend.repository_url
}

output "ecr_frontend_uri" {
  description = "ECR repository URI for the NETMapper frontend image."
  value       = aws_ecr_repository.frontend.repository_url
}

output "secrets_manager_arns" {
  description = "ARNs of the Secrets Manager entries for NETMAPPER_ENCRYPTION_KEY and NETMAPPER_JWT_SECRET. Populate these after apply."
  value = {
    encryption_key = aws_secretsmanager_secret.encryption_key.arn
    jwt_secret     = aws_secretsmanager_secret.jwt_secret.arn
  }
}

output "acm_certificate_arn" {
  description = "ARN of the ACM certificate. Empty when enable_acm = false or domain_name is not set."
  value       = var.enable_acm && var.domain_name != "" ? aws_acm_certificate.main[0].arn : ""
}

output "iam_sa_role_arn" {
  description = "ARN of the IAM role for the EKS service account (IRSA). Annotate the netmapper Kubernetes ServiceAccount with this ARN."
  value       = aws_iam_role.netmapper_sa.arn
}
