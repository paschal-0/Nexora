variable "name" {
  description = "Prefix for every resource name; also the devnet's tag."
  type        = string
  default     = "nexora-devnet"
}

variable "regions" {
  description = "AWS region for each cluster. af-south-1 is opt-in: enable it in the account first."
  type = object({
    africa   = string
    europe   = string
    asia     = string
    americas = string
  })
  default = {
    africa   = "af-south-1"     # Cape Town
    europe   = "eu-central-1"   # Frankfurt
    asia     = "ap-southeast-1" # Singapore
    americas = "us-east-1"      # Virginia
  }
}

variable "validators_per_cluster" {
  description = "Validator VMs per cluster (ROADMAP §6: 4)."
  type        = number
  default     = 4
}

variable "sentries" {
  description = "Run one sentry per validator (ROADMAP P7): validators then take p2p connections from their own sentries only."
  type        = bool
  default     = false
}

variable "validator_instance_type" {
  description = "4 vCPU / 8 GB (ROADMAP §6). c5 is offered in every default region, af-south-1 included."
  type        = string
  default     = "c5.xlarge"
}

variable "validator_disk_gb" {
  type    = number
  default = 200
}

variable "monitor_instance_type" {
  description = "Prometheus, Grafana and Loki for the whole fleet."
  type        = string
  default     = "t3.large"
}

variable "monitor_disk_gb" {
  type    = number
  default = 100
}

variable "ssh_public_key" {
  description = "Contents of the SSH public key installed on every VM (user `ubuntu`)."
  type        = string
}

variable "anchor_cidrs" {
  description = "Region anchor hosts (run elsewhere, in other networks) allowed to reach validators' RPC, e.g. [\"41.0.0.9/32\"]."
  type        = list(string)
  default     = []
}

variable "operator_cidrs" {
  description = "Addresses allowed to SSH in and reach RPC, Grafana and Prometheus, e.g. [\"203.0.113.7/32\"]."
  type        = list(string)
}
