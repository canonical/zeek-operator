# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

resource "juju_application" "zeek" {
  name       = var.app_name
  model_uuid = var.model_uuid

  charm {
    name     = "zeek-operator"
    channel  = var.channel
    revision = var.revision
    base     = var.base
  }

  config      = var.config
  constraints = var.constraints

  # Zeek is a subordinate charm. Its units are placed automatically on the
  # principal application's machines, so no units field is set here.
}
