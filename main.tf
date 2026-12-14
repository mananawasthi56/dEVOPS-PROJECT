
# ==================================================
# INFRAGUARD - TERRAFORM INFRASTRUCTURE
# ==================================================

# 1. TERRAFORM CONFIGURATION

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# ==================================================
# 2. VARIABLES
# ==================================================

variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "ap-south-1"
}

variable "project_name" {
  description = "Project name"
  type        = string
  default     = "infraguard"
}

variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "t3.micro"
}

variable "ssh_allowed_cidr" {
  description = "Admin public IP in CIDR notation"
  type        = string
}

variable "key_name" {
  description = "Existing AWS EC2 key pair name"
  type        = string
}

# ==================================================
# 3. AWS PROVIDER
# ==================================================

provider "aws" {
  region = var.aws_region
}

# ==================================================
# 4. VPC
# ==================================================

resource "aws_vpc" "infraguard_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true

  tags = {
    Name    = "${var.project_name}-VPC"
    Project = var.project_name
  }
}

# ==================================================
# 5. INTERNET GATEWAY
# ==================================================

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.infraguard_vpc.id

  tags = {
    Name = "${var.project_name}-IGW"
  }
}

# ==================================================
# 6. PUBLIC SUBNET
# ==================================================

resource "aws_subnet" "public_subnet" {
  vpc_id                  = aws_vpc.infraguard_vpc.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true

  tags = {
    Name = "${var.project_name}-Public-Subnet"
  }
}

# ==================================================
# 7. ROUTE TABLE
# ==================================================

resource "aws_route_table" "public_rt" {
  vpc_id = aws_vpc.infraguard_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name = "${var.project_name}-RouteTable"
  }
}

# ==================================================
# 8. ROUTE TABLE ASSOCIATION
# ==================================================

resource "aws_route_table_association" "public_assoc" {
  subnet_id      = aws_subnet.public_subnet.id
  route_table_id = aws_route_table.public_rt.id
}

# ==================================================
# 9. SECURITY GROUP
# ==================================================

resource "aws_security_group" "infraguard_sg" {
  name        = "${var.project_name}-SG"
  description = "Security group for InfraGuard servers"
  vpc_id      = aws_vpc.infraguard_vpc.id

  ingress {
    description = "SSH access from admin IP"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.ssh_allowed_cidr]
  }

  ingress {
    description = "HTTP access from admin IP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [var.ssh_allowed_cidr]
  }

  ingress {
    description = "NRPE monitoring between InfraGuard servers"
    from_port   = 5666
    to_port     = 5666
    protocol    = "tcp"
    self        = true
  }

  ingress {
    description = "HTTP monitoring between InfraGuard servers"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    self        = true
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "${var.project_name}-SG"
    Project = var.project_name
  }
}

# ==================================================
# 10. UBUNTU AMI LOOKUP
# ==================================================

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]

  filter {
    name = "name"

    values = [
      "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"
    ]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# ==================================================
# 11. IAM ROLE FOR NAGIOS
# ==================================================

resource "aws_iam_role" "nagios_role" {
  name = "${var.project_name}-nagios-readonly-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"

    Statement = [{
      Effect = "Allow"

      Principal = {
        Service = "ec2.amazonaws.com"
      }

      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Name    = "${var.project_name}-Nagios-Role"
    Project = var.project_name
  }
}

# ==================================================
# 12. READ-ONLY AWS SCANNER POLICY
# ==================================================

resource "aws_iam_policy" "nagios_readonly_policy" {
  name        = "${var.project_name}-aws-readonly-policy"
  description = "Read-only permissions for InfraGuard AWS leak scanner"

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = [{
      Effect = "Allow"

      Action = [
        "ec2:DescribeVolumes",
        "ec2:DescribeAddresses",
        "ec2:DescribeSnapshots",
        "ec2:DescribeInstances",
        "ec2:DescribeRegions"
      ]

      Resource = "*"
    }]
  })

  tags = {
    Name    = "${var.project_name}-ReadOnly-Policy"
    Project = var.project_name
  }
}

# ==================================================
# 13. ATTACH POLICY TO IAM ROLE
# ==================================================

resource "aws_iam_role_policy_attachment" "nagios_policy_attachment" {
  role       = aws_iam_role.nagios_role.name
  policy_arn = aws_iam_policy.nagios_readonly_policy.arn
}

# ==================================================
# 14. IAM INSTANCE PROFILE
# ==================================================

resource "aws_iam_instance_profile" "nagios_profile" {
  name = "${var.project_name}-nagios-instance-profile"
  role = aws_iam_role.nagios_role.name
}

# ==================================================
# 15. NAGIOS SERVER
# ==================================================

resource "aws_instance" "nagios" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public_subnet.id
  vpc_security_group_ids      = [aws_security_group.infraguard_sg.id]
  key_name                    = var.key_name
  associate_public_ip_address = true

  # Attach read-only IAM role
  iam_instance_profile = aws_iam_instance_profile.nagios_profile.name

  root_block_device {
    volume_size = 12
    volume_type = "gp3"
  }

  metadata_options {
    http_tokens = "required"
  }

  tags = {
    Name    = "${var.project_name}-Nagios"
    Project = var.project_name
    Role    = "Monitoring"
  }
}

# ==================================================
# 16. WEB SERVER
# ==================================================

resource "aws_instance" "web" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public_subnet.id
  vpc_security_group_ids      = [aws_security_group.infraguard_sg.id]
  key_name                    = var.key_name
  associate_public_ip_address = true

  user_data = <<-EOF
    #!/bin/bash
    apt-get update -y
    apt-get install -y nginx
    systemctl enable nginx
    systemctl start nginx
    echo "InfraGuard Web Server is Running" > /var/www/html/index.html
  EOF

  root_block_device {
    volume_size = 12
    volume_type = "gp3"
  }

  metadata_options {
    http_tokens = "required"
  }

  tags = {
    Name    = "${var.project_name}-WebServer"
    Project = var.project_name
    Role    = "Web"
  }
}

# ==================================================
# 17. OUTPUTS
# ==================================================

output "vpc_id" {
  description = "InfraGuard VPC ID"
  value       = aws_vpc.infraguard_vpc.id
}

output "nagios_public_ip" {
  description = "Nagios server public IP"
  value       = aws_instance.nagios.public_ip
}

output "web_public_ip" {
  description = "Web server public IP"
  value       = aws_instance.web.public_ip
}

output "nagios_instance_id" {
  value = aws_instance.nagios.id
}

output "web_instance_id" {
  value = aws_instance.web.id
}

output "security_group_id" {
  value = aws_security_group.infraguard_sg.id
}

output "nagios_iam_role_name" {
  description = "IAM role attached to Nagios EC2"
  value       = aws_iam_role.nagios_role.name
}
