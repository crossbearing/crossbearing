# Crossbearing read-only audit role

The access `crossbearing report` needs to run an attribution audit against an
AWS account, and nothing more. Deploy the role in the account you audit, name
your own principal as the one allowed to assume it, and run crossbearing with
that principal's assumed-role credentials.

- **Terraform:** [`main.tf`](./main.tf) — `terraform apply -var crossbearing_principal_arn=… -var external_id=…`
- **CloudFormation:** [`cloudformation.yaml`](./cloudformation.yaml) — one stack, same parameters:

  ```sh
  aws cloudformation deploy \
    --template-file cloudformation.yaml \
    --stack-name crossbearing-readonly \
    --capabilities CAPABILITY_NAMED_IAM \
    --parameter-overrides CrossbearingPrincipalArn=… ExternalId=…
  ```

## What it grants — and nothing else

| Permission | Resource | Why |
|---|---|---|
| `cloudtrail:LookupEvents` | `*` (not scopable) | Read the management-event history the corroboration join runs against |
| `iam:GetRole` | roles in this account | Read a role's **trust policy** to check identity conventions (no credentials, no secrets) |
| `kms:Sign` *(optional)* | one named key ARN | Sign the Agent Evidence Package with **your** key; without `--kms-key` the package is explicitly unsigned |

These are the **only** AWS operations the `crossbearing report` binary makes with
the role's credentials. None of them can create, modify, or delete a resource. The
role is read-only *by architecture*, not just by policy — see
[`../../docs/security/`](../../docs/security/).

## Who assumes the role

crossbearing has no AWS principal of its own and no flag that assumes a role.
The CLI resolves credentials from the standard AWS SDK chain (`AWS_PROFILE`,
`AWS_ACCESS_KEY_ID` and related environment variables, IRSA / web identity,
instance or container credentials) and makes its reads with whatever that chain
returns. The role is assumed with the credentials of a principal you own: by the
AWS CLI before crossbearing starts, as in the CI example below, or by the SDK's
credential chain inside the run when `AWS_PROFILE` names an assume-role profile,
as in the workstation example.

`crossbearing_principal_arn` (Terraform) / `CrossbearingPrincipalArn`
(CloudFormation) is that principal: the IAM role or user that runs crossbearing.
Common choices:

- **An operator's workstation:** a role in a separate tooling or security account
  that engineers reach through SSO or another profile.
- **CI:** the role a pipeline runs as in a separate audit account.

Give the IAM ARN (`arn:aws:iam::<account>:role/<name>`), not an assumed-role
session ARN; `aws iam get-role --role-name <name> --query Role.Arn` prints it,
path included. Cross-account assumption needs both sides to allow it: in the
principal's own account, its identity policy must allow `sts:AssumeRole` on the
`role_arn` / `RoleArn` this role outputs.

### From a workstation: an assume-role profile

Add a profile that assumes the role from the profile your principal already
signs in with (`audit-tooling` below):

```ini
# ~/.aws/config
[profile crossbearing-audit]
role_arn          = arn:aws:iam::111122223333:role/crossbearing-readonly
external_id       = <the external id set on the role>
source_profile    = audit-tooling
role_session_name = crossbearing
```

Confirm the profile lands in the read-only role, then run crossbearing under it:

```sh
aws sts get-caller-identity --profile crossbearing-audit

AWS_PROFILE=crossbearing-audit crossbearing report \
  --transcript ~/.claude/projects/<project>/<session-id>.jsonl \
  --region us-west-2 \
  --pack evidence.json
```

If `audit-tooling` is an SSO profile, run `aws sso login --profile audit-tooling`
first. crossbearing takes its region from `--region` (default: `AWS_REGION`),
not from the profile. `role_session_name` puts `crossbearing` in the session
name of every read the run makes, so its own reads are easy to pick out in
CloudTrail.

### From CI: export the assumed-role credentials

A job running as the named principal assumes the role and exports the session
credentials for crossbearing:

```bash
# EXTERNAL_ID comes from a CI secret. `< <(…)` is bash process substitution.
read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN < <(
  aws sts assume-role \
    --role-arn arn:aws:iam::111122223333:role/crossbearing-readonly \
    --role-session-name crossbearing \
    --external-id "$EXTERNAL_ID" \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' \
    --output text
)
export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

crossbearing report --transcript session.jsonl --region us-west-2 --pack evidence.json
```

Export the keys rather than pointing `AWS_PROFILE` at an assume-role profile.
When static keys are already in the environment, as a CI job's own credentials
often are, the SDK's default chain uses them ahead of `AWS_PROFILE`, and
crossbearing would run as the CI role instead of the read-only role.

## Trust model

- **Named principal, cross-account.** Only the principal ARN you pass can assume
  the role — no wildcard principals. It is your own role or user, typically in a
  separate audit or tooling account, so the audited account trusts exactly one
  identity you already control.
- **External id.** Every `AssumeRole` must present the external id you chose
  (≥ 16 characters); the trust policy's `sts:ExternalId` condition rejects any
  call without it. The assuming side keeps it in its own configuration: the
  profile's `external_id` key, or the CI secret passed to `--external-id`. Being
  able to act as the named principal is therefore not enough on its own, which
  matters when that principal is shared, such as a CI role several pipelines run
  as. AWS documents the condition under
  [confused-deputy prevention](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html).
- **One-hour sessions** (`MaxSessionDuration` 3600). Delete the role to revoke
  access, sessions already issued included: AWS evaluates a session's
  permissions on every call, and a deleted role has none. Removing the principal
  from the trust policy only stops new `AssumeRole` calls; a session already
  issued keeps working until it expires.
- **Deploying twice?** Pass a distinct `role_name` (Terraform) / `RoleName` (CloudFormation)
  per deployment — the role and its inline policy both derive their names from it,
  so two stacks won't collide.

## What it does NOT grant

No `s3:*`, no `PutObject`, no write of any kind, no read of object data, no
secrets, no `kms:Decrypt`. The engine reads logs you already keep and writes the
evidence package to the `--pack` path on the machine that runs it, signed with
your key when you pass `--kms-key`. The role grants no write to the audited
account, and nothing the engine reads is sent anywhere else.

## Verify the policy yourself

```sh
# Terraform: see the exact JSON before applying
terraform plan
# CloudFormation: lint + preview
aws cloudformation validate-template --template-body file://cloudformation.yaml
```

The granted actions are exactly the AWS calls the `crossbearing report` binary
invokes — `cloudtrail:LookupEvents` for the join, `iam:GetRole` for the trust-policy
convention check, and `kms:Sign` only when you pass `--kms-key`. There is no hidden
surface to grant for.
