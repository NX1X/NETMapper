# NETMapper - AWS starter module
#
# STARTER TEMPLATE - not an AWS Well-Architected or Verified Module.
# Production deployments should harden this configuration as noted in
# the "Production hardening" section of README.md.
#
# What this module provisions:
#   - VPC (3 public + 3 private subnets, 3 AZs)
#   - EKS 1.31 cluster + managed node group
#   - RDS PostgreSQL 18 (single-AZ starter; flip to Multi-AZ for prod)
#   - AWS Secrets Manager entries for NETMAPPER_ENCRYPTION_KEY + NETMAPPER_JWT_SECRET
#   - Application Load Balancer (HTTP; conditional HTTPS/ACM)
#   - ECR repositories: netmapper-backend + netmapper-frontend
#   - IAM role for EKS service accounts (Secrets Manager read access)
#
# Prerequisites:
#   - AWS CLI: aws configure (or IAM role / instance profile)
#   - Terraform 1.x, 1.15 or later, on PATH
#   - For ACM/HTTPS: a Route 53-managed hosted zone for domain_name,
#     or create the DNS validation CNAME record manually after apply.

locals {
  prefix = "${var.app_name}-${var.environment}"
  tags = {
    application = var.app_name
    environment = var.environment
    managed_by  = "terraform"
  }
  # Pull 3 AZs from the configured region
  azs = slice(data.aws_availability_zones.available.names, 0, 3)
}

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# VPC
# ---------------------------------------------------------------------------

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = merge(local.tags, { Name = "${local.prefix}-vpc" })
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.tags, { Name = "${local.prefix}-igw" })
}

# Public subnets (ALB + NAT gateways)
resource "aws_subnet" "public" {
  count                   = 3
  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet("10.0.0.0/16", 8, count.index)
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = true

  tags = merge(local.tags, {
    Name                     = "${local.prefix}-public-${local.azs[count.index]}"
    "kubernetes.io/role/elb" = "1"
  })
}

# Private subnets (EKS nodes + RDS)
resource "aws_subnet" "private" {
  count             = 3
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet("10.0.0.0/16", 8, count.index + 10)
  availability_zone = local.azs[count.index]

  tags = merge(local.tags, {
    Name                              = "${local.prefix}-private-${local.azs[count.index]}"
    "kubernetes.io/role/internal-elb" = "1"
  })
}

# NAT gateways (one per AZ for HA; reduce to 1 to cut ~$65/mo in non-prod)
resource "aws_eip" "nat" {
  count  = 3
  domain = "vpc"
  tags   = merge(local.tags, { Name = "${local.prefix}-nat-eip-${count.index}" })
}

resource "aws_nat_gateway" "main" {
  count         = 3
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id
  tags          = merge(local.tags, { Name = "${local.prefix}-nat-${count.index}" })
  depends_on    = [aws_internet_gateway.main]
}

# Route tables
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.tags, { Name = "${local.prefix}-rt-public" })

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 3
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  count  = 3
  vpc_id = aws_vpc.main.id
  tags   = merge(local.tags, { Name = "${local.prefix}-rt-private-${count.index}" })

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.main[count.index].id
  }
}

resource "aws_route_table_association" "private" {
  count          = 3
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

# ---------------------------------------------------------------------------
# EKS cluster
# ---------------------------------------------------------------------------

resource "aws_iam_role" "eks_cluster" {
  name = "${local.prefix}-eks-cluster-role"
  tags = local.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "eks_cluster_policy" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
  role       = aws_iam_role.eks_cluster.name
}

resource "aws_security_group" "eks_cluster" {
  name        = "${local.prefix}-eks-cluster-sg"
  description = "Security group for the EKS control plane"
  vpc_id      = aws_vpc.main.id
  tags        = merge(local.tags, { Name = "${local.prefix}-eks-cluster-sg" })

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "main" {
  name     = var.cluster_name
  role_arn = aws_iam_role.eks_cluster.arn
  version  = "1.31"
  tags     = local.tags

  vpc_config {
    subnet_ids              = concat(aws_subnet.public[*].id, aws_subnet.private[*].id)
    security_group_ids      = [aws_security_group.eks_cluster.id]
    endpoint_private_access = true
    endpoint_public_access  = true
  }

  depends_on = [aws_iam_role_policy_attachment.eks_cluster_policy]
}

# ---------------------------------------------------------------------------
# EKS managed node group
# ---------------------------------------------------------------------------

resource "aws_iam_role" "eks_node_group" {
  name = "${local.prefix}-eks-node-role"
  tags = local.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "eks_worker_node" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
  role       = aws_iam_role.eks_node_group.name
}

resource "aws_iam_role_policy_attachment" "eks_cni" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy"
  role       = aws_iam_role.eks_node_group.name
}

resource "aws_iam_role_policy_attachment" "eks_ecr_read" {
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
  role       = aws_iam_role.eks_node_group.name
}

resource "aws_eks_node_group" "main" {
  cluster_name    = aws_eks_cluster.main.name
  node_group_name = "${local.prefix}-nodes"
  node_role_arn   = aws_iam_role.eks_node_group.arn
  subnet_ids      = aws_subnet.private[*].id
  instance_types  = [var.node_size]
  tags            = local.tags

  scaling_config {
    desired_size = var.node_count
    min_size     = 1
    max_size     = var.node_count + 2
  }

  depends_on = [
    aws_iam_role_policy_attachment.eks_worker_node,
    aws_iam_role_policy_attachment.eks_cni,
    aws_iam_role_policy_attachment.eks_ecr_read,
  ]
}

# ---------------------------------------------------------------------------
# RDS PostgreSQL 18
#
# PostgreSQL 18, like Compose and Helm. RDS offers it from 2025-11-14:
# https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html
# No parameter group is set, so RDS uses its default for the postgres18
# family. allow_major_version_upgrade lets an instance that an older module
# created on 16 upgrade in place instead of failing the apply. Back it up
# first (see README.md).
# ---------------------------------------------------------------------------

resource "aws_security_group" "rds" {
  name        = "${local.prefix}-rds-sg"
  description = "Allow PostgreSQL access from EKS worker nodes"
  vpc_id      = aws_vpc.main.id
  tags        = merge(local.tags, { Name = "${local.prefix}-rds-sg" })

  ingress {
    description = "PostgreSQL from private subnets"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = aws_subnet.private[*].cidr_block
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_subnet_group" "main" {
  name       = "${local.prefix}-db-subnet-group"
  subnet_ids = aws_subnet.private[*].id
  tags       = merge(local.tags, { Name = "${local.prefix}-db-subnet-group" })
}

resource "aws_db_instance" "main" {
  identifier                  = "${local.prefix}-postgres"
  engine                      = "postgres"
  engine_version              = "18"
  allow_major_version_upgrade = true
  instance_class              = var.postgres_size
  db_name                     = "netmapper"
  username                    = var.postgres_username
  password                    = var.postgres_password
  allocated_storage           = 20
  max_allocated_storage       = 100
  storage_type                = "gp3"
  storage_encrypted           = true
  db_subnet_group_name        = aws_db_subnet_group.main.name
  vpc_security_group_ids      = [aws_security_group.rds.id]
  multi_az                    = false # flip to true for production HA
  publicly_accessible         = false
  skip_final_snapshot         = true  # set false for production
  deletion_protection         = false # set true for production
  backup_retention_period     = 7
  tags                        = local.tags
}

# ---------------------------------------------------------------------------
# AWS Secrets Manager
# ---------------------------------------------------------------------------

resource "aws_secretsmanager_secret" "encryption_key" {
  name        = "${local.prefix}/NETMAPPER_ENCRYPTION_KEY"
  description = "Fernet key for NETMapper switch credential encryption. Losing this key makes all stored switch passwords unrecoverable."
  tags        = local.tags
}

resource "aws_secretsmanager_secret_version" "encryption_key" {
  secret_id     = aws_secretsmanager_secret.encryption_key.id
  secret_string = "OPERATOR_MUST_SET_THIS_VALUE"
  # After apply: aws secretsmanager put-secret-value \
  #   --secret-id <arn> --secret-string "<fernet-key>"

  # The real value is set outside Terraform. Without this, every apply would
  # write the placeholder back (or move AWSCURRENT back to it).
  lifecycle {
    ignore_changes = [secret_string, version_stages]
  }
}

resource "aws_secretsmanager_secret" "jwt_secret" {
  name        = "${local.prefix}/NETMAPPER_JWT_SECRET"
  description = "JWT signing secret for NETMapper. Rotating this value invalidates all active sessions."
  tags        = local.tags
}

resource "aws_secretsmanager_secret_version" "jwt_secret" {
  secret_id     = aws_secretsmanager_secret.jwt_secret.id
  secret_string = "OPERATOR_MUST_SET_THIS_VALUE"
  # After apply: aws secretsmanager put-secret-value \
  #   --secret-id <arn> --secret-string "<random-string>"

  # The real value is set outside Terraform. Without this, every apply would
  # write the placeholder back (or move AWSCURRENT back to it).
  lifecycle {
    ignore_changes = [secret_string, version_stages]
  }
}

# ---------------------------------------------------------------------------
# ECR repositories
# ---------------------------------------------------------------------------

resource "aws_ecr_repository" "backend" {
  name                 = "netmapper-backend"
  image_tag_mutability = "MUTABLE"
  tags                 = local.tags

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_repository" "frontend" {
  name                 = "netmapper-frontend"
  image_tag_mutability = "MUTABLE"
  tags                 = local.tags

  image_scanning_configuration {
    scan_on_push = true
  }
}

# ---------------------------------------------------------------------------
# IAM role for EKS service accounts (IRSA) - Secrets Manager read
# ---------------------------------------------------------------------------

# EKS does not register its OIDC issuer as an IAM identity provider by
# itself, so create it here. IRSA needs it.
resource "aws_iam_openid_connect_provider" "eks" {
  url            = aws_eks_cluster.main.identity[0].oidc[0].issuer
  client_id_list = ["sts.amazonaws.com"]
  tags           = local.tags
}

resource "aws_iam_role" "netmapper_sa" {
  name = "${local.prefix}-sa-role"
  tags = local.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = aws_iam_openid_connect_provider.eks.arn
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${replace(aws_iam_openid_connect_provider.eks.url, "https://", "")}:sub" = "system:serviceaccount:default:netmapper"
        }
      }
    }]
  })
}

resource "aws_iam_policy" "secrets_read" {
  name        = "${local.prefix}-secrets-read"
  description = "Allow NETMapper workloads to read secrets from AWS Secrets Manager"
  tags        = local.tags

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "secretsmanager:GetSecretValue",
        "secretsmanager:DescribeSecret",
      ]
      Resource = [
        aws_secretsmanager_secret.encryption_key.arn,
        aws_secretsmanager_secret.jwt_secret.arn,
      ]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "netmapper_sa_secrets" {
  policy_arn = aws_iam_policy.secrets_read.arn
  role       = aws_iam_role.netmapper_sa.name
}

# ---------------------------------------------------------------------------
# Application Load Balancer
# ---------------------------------------------------------------------------

resource "aws_security_group" "alb" {
  name        = "${local.prefix}-alb-sg"
  description = "Allow HTTP and HTTPS inbound to ALB"
  vpc_id      = aws_vpc.main.id
  tags        = merge(local.tags, { Name = "${local.prefix}-alb-sg" })

  ingress {
    description = "HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "main" {
  name               = "${local.prefix}-alb"
  load_balancer_type = "application"
  subnets            = aws_subnet.public[*].id
  security_groups    = [aws_security_group.alb.id]
  tags               = local.tags
}

# All traffic goes to the frontend Pods. The frontend image runs
# nginx-unprivileged on port 8080 and proxies the API paths to the backend
# Service `backend:8000` inside the cluster, so the ALB needs no backend
# target group. Nothing registers targets here: bind the frontend Service to
# this target group with the AWS Load Balancer Controller (TargetGroupBinding).
# With target_type = "ip" the targets are Pod IPs (VPC CNI), on port 8080.
resource "aws_lb_target_group" "frontend" {
  name        = "${local.prefix}-frontend-tg"
  port        = 8080
  protocol    = "HTTP"
  vpc_id      = aws_vpc.main.id
  target_type = "ip"
  tags        = local.tags

  health_check {
    path                = "/"
    port                = "traffic-port"
    matcher             = "200"
    healthy_threshold   = 2
    unhealthy_threshold = 3
    interval            = 30
  }
}

# Let the ALB reach the frontend Pods on port 8080. Pods use the EKS cluster
# security group that EKS creates for the cluster and its managed nodes.
resource "aws_vpc_security_group_ingress_rule" "alb_to_frontend" {
  security_group_id            = aws_eks_cluster.main.vpc_config[0].cluster_security_group_id
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  description                  = "ALB to NETMapper frontend Pods (container port 8080)"
}

# HTTP listener - always created; redirects to HTTPS when ACM is enabled
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = var.enable_acm && var.domain_name != "" ? "redirect" : "forward"

    dynamic "redirect" {
      for_each = var.enable_acm && var.domain_name != "" ? [1] : []
      content {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }

    dynamic "forward" {
      for_each = var.enable_acm && var.domain_name != "" ? [] : [1]
      content {
        target_group {
          arn = aws_lb_target_group.frontend.arn
        }
      }
    }
  }
}

# ACM certificate (DNS validation) - only when both flags are set
resource "aws_acm_certificate" "main" {
  count             = var.enable_acm && var.domain_name != "" ? 1 : 0
  domain_name       = var.domain_name
  validation_method = "DNS"
  tags              = local.tags

  lifecycle {
    create_before_destroy = true
  }
}

# HTTPS listener - only when ACM is enabled
resource "aws_lb_listener" "https" {
  count             = var.enable_acm && var.domain_name != "" ? 1 : 0
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.main[0].arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.frontend.arn
  }
}

# No path-based rule to the backend: the frontend nginx already proxies the
# API paths to `backend:8000`. A path rule here would also catch SPA routes
# such as /devices and /switches and break page reloads.
