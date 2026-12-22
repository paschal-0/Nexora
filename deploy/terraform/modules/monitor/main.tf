# The monitoring host: Prometheus, Grafana and Loki (deploy/monitoring),
# run with Docker Compose by `fleet.sh monitor-setup`.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "name" { type = string }
variable "instance_type" { type = string }
variable "disk_gb" { type = number }
variable "ssh_public_key" { type = string }
variable "operator_cidrs" { type = list(string) }

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

data "aws_vpc" "default" {
  default = true
}

resource "aws_key_pair" "operator" {
  key_name   = "${var.name}-monitor"
  public_key = var.ssh_public_key
}

resource "aws_security_group" "monitor" {
  name        = "${var.name}-monitor"
  description = "Nexora devnet monitoring"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH"
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = var.operator_cidrs
  }
  ingress {
    description = "Grafana"
    protocol    = "tcp"
    from_port   = 3000
    to_port     = 3000
    cidr_blocks = var.operator_cidrs
  }
  ingress {
    description = "Prometheus"
    protocol    = "tcp"
    from_port   = 9090
    to_port     = 9090
    cidr_blocks = var.operator_cidrs
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
  # Loki (3100) from the validators is added by the root module.
}

resource "aws_instance" "monitor" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  key_name               = aws_key_pair.operator.key_name
  vpc_security_group_ids = [aws_security_group.monitor.id]

  root_block_device {
    volume_type = "gp3"
    volume_size = var.disk_gb
  }

  tags = {
    Name = "${var.name}-monitor"
    Role = "monitor"
  }

  lifecycle {
    ignore_changes = [ami]
  }
}

resource "aws_eip" "monitor" {
  domain   = "vpc"
  instance = aws_instance.monitor.id
  tags = {
    Name = "${var.name}-monitor"
  }
}

output "public_ip" {
  value = aws_eip.monitor.public_ip
}

output "security_group_id" {
  value = aws_security_group.monitor.id
}
