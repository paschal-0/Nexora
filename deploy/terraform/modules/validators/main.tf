# The validators of one cluster, in one region, spread over its
# availability zones. Each gets an Elastic IP so its address survives a
# stop/start: the address is baked into every peer's configuration.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "name" { type = string }
variable "cluster" { type = string }
variable "short" {
  description = "Short cluster prefix for node names: af-1, eu-2, …"
  type        = string
}
variable "instances" { type = number }
variable "instance_type" { type = string }
variable "disk_gb" { type = number }
variable "ssh_public_key" { type = string }
variable "operator_cidrs" { type = list(string) }
variable "monitor_cidr" { type = string }
variable "anchor_cidrs" { type = list(string) }
variable "sentries" {
  description = "Put one sentry in front of every validator; validators then accept p2p only from their sentries."
  type        = bool
  default     = false
}

locals {
  sentry_count = var.sentries ? var.instances : 0
}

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

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

resource "aws_key_pair" "operator" {
  key_name   = "${var.name}-${var.cluster}"
  public_key = var.ssh_public_key
}

resource "aws_security_group" "validator" {
  name        = "${var.name}-${var.cluster}-validator"
  description = "Nexora validator"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = var.sentries ? "p2p from this cluster's sentries only" : "p2p"
    protocol    = "tcp"
    from_port   = 30333
    to_port     = 30333
    # Peers dial the sentries' Elastic IPs, so match on those addresses.
    cidr_blocks = var.sentries ? [for e in aws_eip.sentry : "${e.public_ip}/32"] : ["0.0.0.0/0"]
  }
  # Region attestation challenges (signed answers to registered anchors
  # only). Behind sentries, only the anchors may reach a validator at all:
  # they must measure the validator itself, not a sentry.
  dynamic "ingress" {
    for_each = var.sentries ? (length(var.anchor_cidrs) > 0 ? [var.anchor_cidrs] : []) : [["0.0.0.0/0"]]
    content {
      description = "Region attestation challenges"
      protocol    = "udp"
      from_port   = 9944
      to_port     = 9944
      cidr_blocks = ingress.value
    }
  }
  ingress {
    description = "SSH"
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = var.operator_cidrs
  }
  ingress {
    description = "JSON-RPC"
    protocol    = "tcp"
    from_port   = 8545
    to_port     = 8545
    cidr_blocks = concat(var.operator_cidrs, var.anchor_cidrs, [var.monitor_cidr])
  }
  ingress {
    description = "Prometheus scrapes: node exporter (host stats)"
    protocol    = "tcp"
    from_port   = 9100
    to_port     = 9100
    cidr_blocks = [var.monitor_cidr]
  }
  ingress {
    description = "Prometheus scrapes: nexora metrics"
    protocol    = "tcp"
    from_port   = 9615
    to_port     = 9615
    cidr_blocks = [var.monitor_cidr]
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "validator" {
  count                  = var.instances
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  key_name               = aws_key_pair.operator.key_name
  vpc_security_group_ids = [aws_security_group.validator.id]
  # Round-robin over availability zones.
  subnet_id = sort(data.aws_subnets.default.ids)[count.index % length(data.aws_subnets.default.ids)]

  root_block_device {
    volume_type = "gp3"
    volume_size = var.disk_gb
  }

  tags = {
    Name    = "${var.name}-${var.short}-${count.index + 1}"
    Cluster = var.cluster
    Role    = "validator"
  }

  lifecycle {
    # A newer Ubuntu image must not replace running validators.
    ignore_changes = [ami]
  }
}

resource "aws_eip" "validator" {
  count    = var.instances
  domain   = "vpc"
  instance = aws_instance.validator[count.index].id
  tags = {
    Name = "${var.name}-${var.short}-${count.index + 1}"
  }
}

# Sentries: keyless relaying nodes, open to the network, each in front of
# one validator (same index).
resource "aws_security_group" "sentry" {
  count       = var.sentries ? 1 : 0
  name        = "${var.name}-${var.cluster}-sentry"
  description = "Nexora sentry"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "p2p"
    protocol    = "tcp"
    from_port   = 30333
    to_port     = 30333
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    description = "SSH"
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = var.operator_cidrs
  }
  ingress {
    description = "JSON-RPC (also snapshots for fast sync)"
    protocol    = "tcp"
    from_port   = 8545
    to_port     = 8545
    cidr_blocks = concat(var.operator_cidrs, var.anchor_cidrs, [var.monitor_cidr])
  }
  ingress {
    description = "Prometheus scrapes: node exporter (host stats)"
    protocol    = "tcp"
    from_port   = 9100
    to_port     = 9100
    cidr_blocks = [var.monitor_cidr]
  }
  ingress {
    description = "Prometheus scrapes: nexora metrics"
    protocol    = "tcp"
    from_port   = 9615
    to_port     = 9615
    cidr_blocks = [var.monitor_cidr]
  }
  egress {
    protocol    = "-1"
    from_port   = 0
    to_port     = 0
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "sentry" {
  count                  = local.sentry_count
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.instance_type
  key_name               = aws_key_pair.operator.key_name
  vpc_security_group_ids = [aws_security_group.sentry[0].id]
  subnet_id              = sort(data.aws_subnets.default.ids)[count.index % length(data.aws_subnets.default.ids)]

  root_block_device {
    volume_type = "gp3"
    volume_size = var.disk_gb
  }

  tags = {
    Name    = "${var.name}-${var.short}-${count.index + 1}-sentry"
    Cluster = var.cluster
    Role    = "sentry"
  }

  lifecycle {
    ignore_changes = [ami]
  }
}

resource "aws_eip" "sentry" {
  count    = local.sentry_count
  domain   = "vpc"
  instance = aws_instance.sentry[count.index].id
  tags = {
    Name = "${var.name}-${var.short}-${count.index + 1}-sentry"
  }
}

output "sentries" {
  value = [
    for i in range(local.sentry_count) : {
      name      = "${var.short}-${i + 1}-sentry"
      validator = "${var.short}-${i + 1}"
      cluster   = var.cluster
      public_ip = aws_eip.sentry[i].public_ip
    }
  ]
}

output "validators" {
  value = [
    for i in range(var.instances) : {
      name      = "${var.short}-${i + 1}"
      cluster   = var.cluster
      public_ip = aws_eip.validator[i].public_ip
      region    = aws_instance.validator[i].availability_zone
    }
  ]
}
