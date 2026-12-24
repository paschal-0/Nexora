# The cross-region devnet (ROADMAP §P4): validators in four AWS regions, one
# per cluster, plus a monitoring host in Europe.
#
# Ports:
#   30333  p2p        open to everyone (Noise-authenticated, like any chain);
#                     with `sentries`, only sentries are open and validators
#                     accept p2p from their own sentries alone
#   9944   attestation UDP, open to everyone (answers only registered anchors);
#                     with `sentries`, the anchors only
#   8545   JSON-RPC   operators, region anchors and the monitor
#   9615   metrics    the monitor
#   9100   host stats the monitor (node exporter)
#   22     SSH        operators
#   3000   Grafana    operators (monitor host)
#   9090   Prometheus operators (monitor host)
#   3100   Loki       the validators push logs (monitor host)

locals {
  tags = {
    Project = "nexora"
    Devnet  = var.name
  }
}

module "monitor" {
  source    = "./modules/monitor"
  providers = { aws = aws.europe }

  name           = var.name
  instance_type  = var.monitor_instance_type
  disk_gb        = var.monitor_disk_gb
  ssh_public_key = var.ssh_public_key
  operator_cidrs = var.operator_cidrs
}

module "africa" {
  source    = "./modules/validators"
  providers = { aws = aws.africa }

  name           = var.name
  cluster        = "africa"
  short          = "af"
  instances      = var.validators_per_cluster
  instance_type  = var.validator_instance_type
  disk_gb        = var.validator_disk_gb
  ssh_public_key = var.ssh_public_key
  operator_cidrs = var.operator_cidrs
  monitor_cidr   = "${module.monitor.public_ip}/32"
  anchor_cidrs   = var.anchor_cidrs
  sentries       = var.sentries
}

module "europe" {
  source    = "./modules/validators"
  providers = { aws = aws.europe }

  name           = var.name
  cluster        = "europe"
  short          = "eu"
  instances      = var.validators_per_cluster
  instance_type  = var.validator_instance_type
  disk_gb        = var.validator_disk_gb
  ssh_public_key = var.ssh_public_key
  operator_cidrs = var.operator_cidrs
  monitor_cidr   = "${module.monitor.public_ip}/32"
  anchor_cidrs   = var.anchor_cidrs
  sentries       = var.sentries
}

module "asia" {
  source    = "./modules/validators"
  providers = { aws = aws.asia }

  name           = var.name
  cluster        = "asia"
  short          = "as"
  instances      = var.validators_per_cluster
  instance_type  = var.validator_instance_type
  disk_gb        = var.validator_disk_gb
  ssh_public_key = var.ssh_public_key
  operator_cidrs = var.operator_cidrs
  monitor_cidr   = "${module.monitor.public_ip}/32"
  anchor_cidrs   = var.anchor_cidrs
  sentries       = var.sentries
}

module "americas" {
  source    = "./modules/validators"
  providers = { aws = aws.americas }

  name           = var.name
  cluster        = "americas"
  short          = "am"
  instances      = var.validators_per_cluster
  instance_type  = var.validator_instance_type
  disk_gb        = var.validator_disk_gb
  ssh_public_key = var.ssh_public_key
  operator_cidrs = var.operator_cidrs
  monitor_cidr   = "${module.monitor.public_ip}/32"
  anchor_cidrs   = var.anchor_cidrs
  sentries       = var.sentries
}

locals {
  validators = concat(
    module.africa.validators,
    module.europe.validators,
    module.asia.validators,
    module.americas.validators,
  )
  sentries = concat(
    module.africa.sentries,
    module.europe.sentries,
    module.asia.sentries,
    module.americas.sentries,
  )
}

# Validators push logs to Loki on the monitor. Added here, after both sides
# exist, because the monitor's address is also an input to the validators.
resource "aws_security_group_rule" "loki_from_validators" {
  provider          = aws.europe
  type              = "ingress"
  description       = "Loki log push from validators and sentries"
  security_group_id = module.monitor.security_group_id
  protocol          = "tcp"
  from_port         = 3100
  to_port           = 3100
  cidr_blocks       = [for v in concat(local.validators, local.sentries) : "${v.public_ip}/32"]
}
