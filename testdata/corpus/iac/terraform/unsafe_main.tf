# SPDX-License-Identifier: Apache-2.0
resource "aws_security_group" "open_ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public_logs" {
  bucket = "public-logs"
  acl    = "public-read"
}

resource "aws_db_instance" "unencrypted_db" {
  identifier        = "legacy-db"
  storage_encrypted = false
}

resource "aws_iam_policy" "admin_wildcard" {
  name = "admin-wildcard"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_lb_listener" "plaintext_http" {
  port     = 80
  protocol = "HTTP"
  default_action {
    type = "forward"
  }
}
