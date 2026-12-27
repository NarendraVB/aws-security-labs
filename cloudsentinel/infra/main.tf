terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project = "cloudsentinel"
      Purpose = "security-lab"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id  = data.aws_caller_identity.current.account_id
  name        = "cloudsentinel"
  logs_bucket = "${local.name}-logs-${local.account_id}-${var.region}"
  decoy_bucket = "${local.name}-decoy-${local.account_id}-${var.region}"
  victim_role = "${local.name}-victim-role"
}

# ---------------------------------------------------------------------------
# Log bucket: cloudtrail/, vpcflow/, host/ (Fluent Bit) all land here
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "logs" {
  bucket        = local.logs_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "expire-lab-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = 30
    }
  }
}

data "aws_iam_policy_document" "logs_bucket" {
  # CloudTrail delivery
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.logs.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/cloudtrail/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
  # VPC Flow Logs delivery
  statement {
    sid       = "FlowLogsAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.logs.arn]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
  statement {
    sid       = "FlowLogsWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/vpcflow/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.logs_bucket.json
}

# ---------------------------------------------------------------------------
# CloudTrail (management events)
# ---------------------------------------------------------------------------
resource "aws_cloudtrail" "lab" {
  count                         = var.create_trail ? 1 : 0
  name                          = "${local.name}-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.logs]
}

# ---------------------------------------------------------------------------
# Network: one public subnet, no NAT gateway (NAT costs money)
# ---------------------------------------------------------------------------
resource "aws_vpc" "lab" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${local.name}-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.20.1.0/24"
  availability_zone       = "${var.region}a"
  map_public_ip_on_launch = true
  tags                    = { Name = "${local.name}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_flow_log" "lab" {
  vpc_id                   = aws_vpc.lab.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${aws_s3_bucket.logs.arn}/vpcflow/"
  max_aggregation_interval = 60
  depends_on               = [aws_s3_bucket_policy.logs]
}

resource "aws_security_group" "victim" {
  name        = "${local.name}-victim-sg"
  description = "Victim reachable only from the attacker IP"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH from attacker only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_ip_cidr]
  }
  ingress {
    description = "HTTP (DVWA) from attacker only"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [var.my_ip_cidr]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ---------------------------------------------------------------------------
# Victim IAM role: log shipping + a deliberately over-broad S3 grant (stage 5)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "victim" {
  name               = local.victim_role
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.victim.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "victim_inline" {
  statement {
    sid       = "ShipHostLogs"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/host/*"]
  }
  # The misconfiguration the attacker abuses after stealing instance credentials
  statement {
    sid       = "OverlyBroadRead"
    actions   = ["s3:ListAllMyBuckets", "s3:ListBucket", "s3:GetObject"]
    resources = ["*", aws_s3_bucket.decoy.arn, "${aws_s3_bucket.decoy.arn}/*"]
  }
}

resource "aws_iam_role_policy" "victim" {
  name   = "${local.name}-victim-inline"
  role   = aws_iam_role.victim.id
  policy = data.aws_iam_policy_document.victim_inline.json
}

resource "aws_iam_instance_profile" "victim" {
  name = "${local.name}-victim-profile"
  role = aws_iam_role.victim.name
}

# ---------------------------------------------------------------------------
# Decoy "sensitive" data (all fake) for the attacker to find
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "decoy" {
  bucket        = local.decoy_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "decoy" {
  bucket                  = aws_s3_bucket.decoy.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "decoy_customers" {
  bucket  = aws_s3_bucket.decoy.id
  key     = "finance/customers_export.csv"
  content = <<-EOT
    id,name,email,plan
    1,Test User One,user1@example.com,gold
    2,Test User Two,user2@example.com,silver
    # FAKE DATA - CloudSentinel lab decoy
  EOT
}

resource "aws_s3_object" "decoy_env" {
  bucket  = aws_s3_bucket.decoy.id
  key     = "config/prod.env"
  content = <<-EOT
    # FAKE - CloudSentinel lab decoy, not a real credential
    DB_HOST=db.internal.example
    DB_USER=app
    DB_PASS=FAKE-not-a-real-password
  EOT
}

# ---------------------------------------------------------------------------
# Victim instance
# ---------------------------------------------------------------------------
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

resource "aws_instance" "victim" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.victim.id]
  iam_instance_profile        = aws_iam_instance_profile.victim.name
  user_data_replace_on_change = true

  user_data = templatefile("${path.module}/victim_userdata.sh.tftpl", {
    logs_bucket    = aws_s3_bucket.logs.id
    region         = var.region
    weak_password  = var.weak_password
    lab_vulnerable = var.lab_vulnerable
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = var.lab_vulnerable ? "optional" : "required" # IMDSv1 allowed only in attack run
    http_put_response_hop_limit = var.lab_vulnerable ? 2 : 1
  }

  root_block_device {
    volume_size = 12
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "${local.name}-victim" }
}

# ---------------------------------------------------------------------------
# Cost guardrail
# ---------------------------------------------------------------------------
resource "aws_budgets_budget" "lab" {
  count        = var.create_budget ? 1 : 0
  name         = "${local.name}-budget"
  budget_type  = "COST"
  limit_amount = "5"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
}
