# SPDX-License-Identifier: Apache-2.0
resource "aws_security_group" "web_https" {
  name = "web-https"
  ingress {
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

resource "aws_s3_bucket_public_access_block" "locked" {
  bucket                  = "private-logs"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "encrypted_db" {
  identifier          = "prod-db"
  publicly_accessible = false
  storage_encrypted   = true
}

data "aws_iam_policy_document" "deny_root_actions" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::private-logs/*"]
  }
}

resource "aws_lb_listener" "http_redirect" {
  port     = 80
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_ebs_volume" "encrypted_data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
}

resource "aws_lb_listener" "tls13_modern" {
  port       = 443
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
