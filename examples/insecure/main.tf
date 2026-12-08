# Deliberately insecure stack used to prove the gate blocks bad changes.
# Every custom TPG rule and several high-severity Checkov checks fire here.
# Do not deploy.

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws" # TPG003: no version constraint
    }
  }
}

provider "aws" {
  region     = "us-east-1"
  access_key = "EXAMPLE-NOT-A-REAL-KEY" # TPG004: static credentials (Checkov only flags real-looking AKIA keys)
  secret_key = "EXAMPLE-NOT-A-REAL-SECRET"
}

variable "db_password" {
  type    = string
  default = "Sup3rS3cret!" # TPG005: hardcoded secret default
}

module "vpc" {
  source = "github.com/rjones18/AWS-VPC-TERRAFORM-MODULE?ref=main" # TPG001: branch, not a tag
}

module "s3" {
  source = "terraform-aws-modules/s3-bucket/aws" # TPG002: no version
}

resource "aws_security_group" "db" {
  name        = "db"
  description = "Database access"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description = "Postgres from anywhere" # TPG006: 5432 open to the internet
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  # TPG007: no Owner / Environment tags
}

resource "aws_db_instance" "app" {
  identifier          = "app"
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "app"
  password            = var.db_password
  publicly_accessible = true # CKV_AWS_17
  skip_final_snapshot = true

  tags = {
    Owner       = "platform"
    Environment = "dev"
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "rjones18-policy-gate-example-logs"

  tags = {
    Owner       = "platform"
    Environment = "dev"
  }
}
