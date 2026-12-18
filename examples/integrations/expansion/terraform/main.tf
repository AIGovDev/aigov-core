terraform {
  required_version = ">= 1.7.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

variable "bucket_name" {
  type        = string
  description = "Globally unique private evidence bucket name."
}

variable "role_name_prefix" {
  type        = string
  description = "Short prefix for the two IAM roles."
  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,40}$", var.role_name_prefix))
    error_message = "Use 1–40 alphanumeric, dash, or underscore characters."
  }
}

variable "writer_principal_arn" {
  type        = string
  description = "Existing workload IAM role ARN allowed to assume the writer role."
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.writer_principal_arn))
    error_message = "Supply an exact IAM role ARN, not an account root or wildcard."
  }
}

variable "reader_principal_arn" {
  type        = string
  description = "Existing auditor IAM role ARN allowed to assume the reader role."
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.reader_principal_arn))
    error_message = "Supply an exact IAM role ARN, not an account root or wildcard."
  }
}

locals {
  object_arn = "${aws_s3_bucket.evidence.arn}/audit-evidence/*"
  principals = {
    writer = var.writer_principal_arn
    reader = var.reader_principal_arn
  }
  action_by_role = {
    writer = "s3:PutObject"
    reader = "s3:GetObject"
  }
}

resource "aws_s3_bucket" "evidence" {
  bucket        = var.bucket_name
  force_destroy = false

  lifecycle {
    precondition {
      condition     = var.writer_principal_arn != var.reader_principal_arn
      error_message = "Use different IAM principals for writing and auditing."
    }
  }
}

resource "aws_s3_bucket_public_access_block" "all" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "owner" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "require_tls" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyUnencryptedTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_iam_role" "evidence" {
  for_each = local.principals
  name     = "${var.role_name_prefix}-${each.key}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = each.value }
    }]
  })
}

resource "aws_iam_role_policy" "evidence" {
  for_each = local.principals
  name     = "aigov-evidence-${each.key}"
  role     = aws_iam_role.evidence[each.key].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = [local.action_by_role[each.key]]
      Resource = [local.object_arn]
    }]
  })
}

output "bucket_name" {
  value = aws_s3_bucket.evidence.bucket
}

output "writer_role_arn" {
  value = aws_iam_role.evidence["writer"].arn
}

output "reader_role_arn" {
  value = aws_iam_role.evidence["reader"].arn
}
