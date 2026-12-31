terraform {
  required_version = ">= 1.4.0"
}
variable "enabled_targets" {
  type    = set(string)
  default = []
}
locals {
  base = jsondecode(file("${path.module}/../config/policy.json"))
  policy = {
    budgets = local.base.budgets
    targets = { for name, target in local.base.targets : name => merge(target, {
      enabled = contains(var.enabled_targets, name)
    }) }
  }
}
resource "terraform_data" "validate" {
  input = local.policy
  lifecycle {
    precondition {
      condition = alltrue([for name in var.enabled_targets : contains(keys(local.base.targets), name)])
      error_message = "Unknown destination name."
    }
    precondition {
      condition = alltrue([for target in values(local.policy.targets) : contains(keys(local.base.budgets), target.budget)])
      error_message = "Every target must use a defined quota bucket."
    }
  }
}
output "policy" {
  value = terraform_data.validate.output
}
