resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_vpc" "lab_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "self-healing-vpc"
  }
}

resource "aws_security_group" "target_sg" {
  name        = "self-healing-target-sg"
  description = "Protected security group monitored by EventBridge and Lambda"
  vpc_id      = aws_vpc.lab_vpc.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "self-healing-target-sg"
  }
}

resource "aws_s3_bucket" "target_bucket" {
  bucket        = "self-healing-target-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "target_bucket_pab" {
  bucket = aws_s3_bucket.target_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}