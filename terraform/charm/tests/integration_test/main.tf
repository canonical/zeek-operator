# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

terraform {
  required_version = ">= 1.12, < 2.0"
  required_providers {
    external = {
      version = "> 2"
      source  = "hashicorp/external"
    }
    juju = {
      version = ">= 1.0, < 3.0"
      source  = "juju/juju"
    }
  }
}

provider "juju" {}

variable "model_uuid" {
  type = string
}

resource "juju_application" "principal" {
  model_uuid = var.model_uuid

  charm {
    base    = "ubuntu@24.04"
    channel = "latest/stable"
    name    = "ubuntu"
  }

  constraints = "virt-type=virtual-machine cores=2 mem=4G"
  units       = 1
}

resource "juju_integration" "zeek_general_info" {
  model_uuid = var.model_uuid

  application {
    name     = "zeek"
    endpoint = "general-info"
  }

  application {
    name     = juju_application.principal.name
    endpoint = "juju-info"
  }
}

# tflint-ignore: terraform_unused_declarations
data "external" "app_status" {
  program = ["bash", "${path.module}/wait-for-active.sh", var.model_uuid, "zeek", "10m"]

  depends_on = [
    juju_integration.zeek_general_info
  ]
}
