terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

# One provider per cluster region. Terraform cannot create providers in a
# loop, so the four regions are spelled out here and in main.tf.

provider "aws" {
  alias  = "africa"
  region = var.regions.africa
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "europe"
  region = var.regions.europe
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "asia"
  region = var.regions.asia
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "americas"
  region = var.regions.americas
  default_tags { tags = local.tags }
}
