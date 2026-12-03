# Crossbearing read-only audit role.
#
# Grants ONLY the actions the `crossbearing report` binary invokes in the
# audited account — every one read-only, none capable of mutating
# infrastructure. The principal that runs crossbearing (your own IAM role or
# user, typically in a separate audit or tooling account) assumes this role
# cross-account, gated by an external id you choose, and crossbearing makes its
# reads with the resulting session credentials. Deploy with `terraform apply`,
# point that principal's profile or CI job at the output role ARN and your
# external id, and revoke any time by deleting the role.
#
# What each permission is for:
#   cloudtrail:LookupEvents  — read the management-event history the join runs against
#   iam:GetRole              — read a role's trust policy to check identity conventions
#   kms:Sign (optional)      — sign the Agent Evidence Package with YOUR key; leave
#                              it unset and run without --kms-key for an unsigned package

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "crossbearing_principal_arn" {
  description = "ARN of the IAM role or user that runs crossbearing and may assume this role, typically in a separate audit or tooling account."
  type        = string
}

variable "external_id" {
  description = "Value the principal must present as the external id on every AssumeRole. You choose it and keep it in the assuming side's configuration (the profile's external_id key, or the CI secret passed to --external-id)."
  type        = string
  validation {
    condition     = length(var.external_id) >= 16
    error_message = "Use an external id of at least 16 characters."
  }
}

variable "kms_signing_key_arn" {
  description = "Optional: the KMS key crossbearing signs the Agent Evidence Package with. Empty grants no KMS permission; run without --kms-key and the package is explicitly unsigned."
  type        = string
  default     = ""
}

variable "role_name" {
  description = "Name for the created role."
  type        = string
  default     = "crossbearing-readonly"
}

data "aws_caller_identity" "current" {}

# Trust policy: only the principal that runs crossbearing, and only when it
# presents the external id. No wildcard principals.
data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "AssumeWithExternalId"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.crossbearing_principal_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

data "aws_iam_policy_document" "readonly" {
  # cloudtrail:LookupEvents does not support resource-level scoping — AWS
  # requires "*".
  statement {
    sid       = "CrossbearingReadAccountWide"
    effect    = "Allow"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }

  # iam:GetRole reads role metadata + trust policy (no credentials, no secrets);
  # scoped to roles in this account.
  statement {
    sid       = "CrossbearingReadRoleTrustPolicies"
    effect    = "Allow"
    actions   = ["iam:GetRole"]
    resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/*"]
  }

  # Optional: sign the evidence package with the one named key.
  dynamic "statement" {
    for_each = var.kms_signing_key_arn == "" ? [] : [1]
    content {
      sid       = "CrossbearingSignEvidence"
      effect    = "Allow"
      actions   = ["kms:Sign"]
      resources = [var.kms_signing_key_arn]
    }
  }
}

resource "aws_iam_role" "crossbearing_readonly" {
  name                 = var.role_name
  description          = "Read-only audit access for crossbearing (agent attribution). No write, create or delete permission of any kind."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
  tags = {
    Tool    = "crossbearing"
    Purpose = "agent-attribution-audit"
    Access  = "read-only"
  }
}

resource "aws_iam_role_policy" "crossbearing_readonly" {
  name   = "${var.role_name}-policy"
  role   = aws_iam_role.crossbearing_readonly.id
  policy = data.aws_iam_policy_document.readonly.json
}

output "role_arn" {
  description = "ARN of the read-only role, which the principal that runs crossbearing assumes with the external id. Either AWS_PROFILE names an assume-role profile with this ARN as role_arn, and the AWS SDK credential chain assumes the role inside the run, or aws sts assume-role assumes it before crossbearing starts and the session credentials are exported to the environment."
  value       = aws_iam_role.crossbearing_readonly.arn
}
