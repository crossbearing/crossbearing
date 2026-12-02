# Security questionnaire — answer pack

Pre-answered to the questions a CAIQ-Lite / SIG-Lite review asks of software a
team plans to run. The throughline is architectural: crossbearing is a binary
**you run in your own environment**, read-only against your AWS account, under
credentials you control. It holds **none of your data** and has **no backend or
sub-processors**, so most data-risk questions are answered by what the engine
*cannot* do rather than by process controls around a hosted service. Read it
alongside the [SBOM](./sbom.md), the
[read-only role](../../deploy/readonly-role/), the
[data-flow](./data-flow.md), the [threat model](../threat-model.md), and the
[runbook](../runbook.md).

> Crossbearing has one maintainer. Where an enterprise GRC program would point
> to a formal control, these answers point to the architecture that removes the
> risk the control mitigates.

## 1. Product & deployment

- **What is it?** A read-only evidence engine: it corroborates what your AI agents
  *claimed* they did against what your cloud *recorded*, and emits a signed,
  hash-chained Agent Evidence Package mapped to SOC 2 / ISO 42001 controls.
- **Deployment model?** A small Go binary you run **inside your AWS account** (or on
  an operator's machine or CI runner using a read-only role into it). There is
  **no SaaS, no multi-tenant platform, and no hosted component** in the data path.
- **Where does it run?** Your account / your CI / your laptop. You control where.

## 2. Data — access, processing, storage, transmission

- **What data does it read?** The agent's own session record you hand it
  (a Claude Code transcript and/or a Bedrock model-invocation log), CloudTrail
  management events and IAM role trust policies (read-only), plus any audit-log
  exports *you* hand it (Kubernetes / GitHub / GCP / Azure). It reads logs you
  already keep.
- **Does data leave your environment?** **No.** The engine has no backend to send
  data to and no telemetry. The join runs in the binary's process; the evidence
  package is written to the path you pass with `--pack`. The crossbearing project
  receives nothing from a run.
- **Does anything store your data?** Only what you keep. The engine is stateless
  between runs; it persists nothing except the evidence package it writes to the
  path you choose.
- **PII?** The engine processes identity strings that already exist in your logs
  (IAM ARNs, usernames, the human a session is attributed to). It does not collect,
  enrich, or transmit them anywhere; they appear only in what the run writes on
  the machine that runs it: the report, the evidence package, and warnings on
  stderr (a role the convention check could not read is named there).
- **Data in transit?** Only between the binary and AWS service endpoints, over
  **TLS** (AWS SDK default). No other network egress.

## 3. Access management

- **How does crossbearing get access to the account?** Through credentials you
  control. You deploy a single **read-only IAM role**
  ([`deploy/readonly-role`](../../deploy/readonly-role/)) in the audited account
  and name your own principal in its trust policy: an IAM role or user, typically
  in a separate audit or tooling account, such as the role an operator's profile
  or a CI job runs as. That principal assumes the role, presenting an
  **external id** you choose, and crossbearing runs with the resulting session
  credentials from the standard AWS credential chain. The CLI has no principal of
  its own and no flag that assumes a role.
- **What can that access do?** `cloudtrail:LookupEvents` and `iam:GetRole` — and
  `kms:Sign` on one key you name, only if you opt into signing. **No write, create,
  delete, or object-read permission of any kind.**
- **Standing access?** No. Sessions last at most one hour (the role's
  `MaxSessionDuration`). Deleting the role revokes access, sessions already
  issued included; removing your principal from its trust policy stops new
  sessions, and one already issued lasts until it expires. Access is read-only by
  architecture, not just by policy.
- **Least privilege?** The granted actions are exactly the AWS calls the `crossbearing
  report` binary invokes (`cloudtrail:LookupEvents`, `iam:GetRole`, and `kms:Sign` only
  when signing) — there is no broader surface to grant for.

## 4. Encryption

- **At rest?** The engine stores no data. It writes the evidence package as JSON to
  the file path you choose (`--pack`); it is stored wherever you put it, under
  whatever encryption you apply there. When signed (`--kms-key`), it is signed with
  **your** KMS key.
- **In transit?** TLS to AWS endpoints.
- **Signing / integrity?** Findings are SHA-256 hash-chained. When you pass
  `--kms-key`, the package is signed detached with **your** AWS KMS key
  (`ECDSA_SHA_256` by default); without it the package is emitted explicitly
  unsigned. The engine never holds signing-key material — KMS performs the
  signature.
- **Key management?** Your KMS key, your key policy, your rotation. The engine calls
  only `kms:Sign`; it never exports, decrypts, or fetches key material.

## 5. Sub-processors & third parties

- **Sub-processors?** **None.** No SaaS dependencies, no hosting provider holding
  your data (the engine runs where you run it), no telemetry/analytics, no
  third-party APIs in the data path.
- **Third-party libraries?** The AWS SDK for Go v2 (the CloudTrail, IAM, KMS and STS
  clients, plus the SSO, SSO OIDC and sign-in services its credential chain needs)
  and smithy-go — every component Apache-2.0, **zero non-AWS dependencies**. The
  [SBOM](./sbom.md) is the complete list.
- **AI/LLM use?** The engine **does not call any model** — it is read-only and
  consumes logs; it never sends your data to an LLM.

## 6. Secure development & vulnerability management

- **SDLC?** Every change to `main` is a pull request, squash-merged (the only merge
  method enabled), and must pass the `verify` CI check against an up-to-date base
  with all conversations resolved. `main` requires signed commits and linear
  history, blocks force pushes and deletion, and applies these rules to
  administrators too, so there is no bypass. Crossbearing has a single maintainer,
  so there is no second human reviewer: the CI gates below are the review every
  change must pass. `gh api repos/crossbearing/crossbearing/branches/main/protection`
  shows the enforced settings.
- **CI gates (all hard-fail):** `gofmt`, `go vet`, the test suite under `-race`, a
  fuzz smoke over the untrusted-input parsers, **`govulncheck`**, CycloneDX SBOM
  regeneration, and **`osv-scanner`** over `go.mod` and the regenerated SBOM. The
  same job also runs weekly against an unchanged tree and on demand — see
  `.github/workflows/ci.yml`.
- **Dependency hygiene?** Pinned `go.mod`/`go.sum` with checksums; toolchain pinned
  by the `toolchain` directive in `go.mod`, which CI builds with; lean single-vendor tree (the SBOM is short by design).
- **Vulnerability response?** `govulncheck` gates every build; the toolchain pin is
  kept on the newest Go release, and advances whenever an advisory flags it.

## 7. Logging, monitoring & authentication

- **Authentication?** The engine has no auth system of its own — it uses **your**
  AWS IAM. It stores no credentials; it resolves them from the standard AWS chain
  at run time.
- **Audit of the engine's own actions?** Every read and signing call the engine
  makes is a CloudTrail management event recorded under the read-only role's
  session — you can audit crossbearing with crossbearing. The `AssumeRole` call
  that opens the session is recorded under your principal.
- **Application logging?** Stdlib `slog`, to stderr; no log shipping anywhere.

## 8. Resilience, incident response & business continuity

- **Blast radius of a compromise on the crossbearing side?** There is no
  crossbearing-side service, credential, or datastore in the data path: the
  project holds none of your data and no access to your account, so a compromise
  of the project's own infrastructure exposes neither. Code running as
  crossbearing acts with whatever credentials its environment provides. Given only
  the read-only role's session credentials, it can read CloudTrail and role trust
  policies and sign with the one key you named, and cannot create, modify, or
  delete anything in your account. Run under
  an assume-role profile, the process can also reach the source profile's
  credentials, so it is bounded by that principal's permissions instead. Section 6
  covers the controls on the code itself.
- **Availability dependency?** None on crossbearing — the engine is a binary you run;
  there is no service whose outage affects you. The emitted evidence is verifiable
  offline by the independent MIT-licensed verifier, with no dependency on the
  engine that produced it.
- **Security issue handling?** Security issues in crossbearing are reported and
  handled under the org
  [security policy](https://github.com/crossbearing/.github/blob/main/SECURITY.md).
  The engine stores none of your data between runs, so there is no stored data for
  such an issue to expose.

## 9. Compliance & assurance

- **Certifications?** None. crossbearing is software you run, not a hosted
  service; its assurance is architectural (read-only, runs in your environment,
  no data custody, no sub-processors) plus a published
  [threat model](../threat-model.md) and this pack.
- **What it produces for *your* compliance:** the Agent Evidence Package maps to
  SOC 2 CC6.1 / CC7.2 / CC8.1 and ISO/IEC 42001:2023 Annex A (A.3.2 / A.6.2.8 /
  A.6.2.6), and is independently verifiable with the MIT-licensed verifier at
  github.com/crossbearing/verify — see the [runbook](../runbook.md#verifying-an-evidence-package).
- **Threat model / pen test?** A code-cited STRIDE [threat model](../threat-model.md)
  is published with residual risks, and the source is available for your own or a
  third-party review.

---
*Questions this pack doesn't cover usually resolve the same way: the engine is
read-only, runs in your environment under your credentials, holds no data, and
has no sub-processors. The source, the [threat model](../threat-model.md) and the
[read-only role](../../deploy/readonly-role/) are where to check each claim.*
