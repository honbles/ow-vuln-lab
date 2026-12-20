# Lab shop infrastructure. INTENTIONALLY INSECURE: the IaC scanners should flag every block. Never apply it.
provider "aws" {
  region     = "eu-west-1"
  access_key = "AKIAZ3MW7QK4UXH2LPTN"                      # FAKE, hard-coded on purpose
  secret_key = "q8Lr2vT5nWb9XcK3mZp7Ds1Fg4Hj6Ky0Qa2Ue8Rt" # FAKE
}

resource "aws_s3_bucket" "receipts" {
  bucket = "lab-shop-receipts"
  acl    = "public-read" # public bucket
}

resource "aws_security_group" "shop" {
  name = "lab-shop"
  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    description = "database from anywhere"
    from_port   = 5432
    to_port     = 5432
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

resource "aws_db_instance" "shop" {
  identifier          = "lab-shop"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "shop"
  password            = "Sup3rS3cret!" # hard-coded
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}

resource "aws_iam_policy" "shop" {
  name   = "lab-shop-everything"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
