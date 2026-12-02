# Agent-suspect scoping

Section 01a of the HTML report and the `AGENT-SUSPECT` block of the text report
both come from one classifier, `attribute.AgentSuspect` in
`internal/attribute/scope.go`, which the `--agent-session-pattern` flag feeds. It
runs after the join and labels the unattributed findings it can positively tie to
an agent, so an auditor knows where to look first on an account where agent and
human activity share principals. It never removes a finding and never names a
human.

## What it separates

The join already drops most account noise. A record outside every agent session
window that carries no SourceIdentity is out of scope (`corroborate.Join`), so
service sessions that never overlap an agent window never become findings. An
`Unattributed` finding is a record that no claim matched, falls inside an agent
session window, is production-touching (per `--production-match`), carries no
SourceIdentity, and belongs to a session bound to no human.

What the join cannot separate is activity on the same principal in the same
window. An SSO cache hands the same role session to an engineer's terminal and to
an agent, so an `s3:CreateBucket` the engineer runs while the agent is working
lands as `Unattributed` exactly like the agent's own. `--principal` does not
separate them either. It names the agent's principal so the join may corroborate
that principal's writes (`MatchPolicy.AgentRecord`), and it scopes the credential
sessions `attribute.Bind` considers, but every in-window record still enters the
join, and a bystander on the same principal matches the same substring.

Agent-suspect scoping answers the narrower question, which of these unattributed
records carry positive evidence of being the agent's, as a second view over the
same findings.

## Rules

- **Labels, never filters.** The classifier runs over findings the join already
  produced. Tier 1 (every unattributed finding) is unchanged; tier 2
  (agent-suspect) is a subset of it. No tier-2 decision removes a record from
  tier 1.
- **Fail-open.** A record enters tier 2 only on a named positive signal. Without
  one, `AgentSuspect` returns `false` with an empty reason, and the record stays in
  tier 1 only.
- **Never asserts a human.** `AgentSuspect` returns `(bool, reason)`. `Human` is set
  only by the attribution ladder (SourceIdentity, session tags, impersonation); a
  tier-2 card with no human still reads unattributed.
- **Not signed.** The evidence package is built from the complete `rep.Findings`
  (`writePack` in `cmd/crossbearing/main.go`). Tier 2 is render-only and never
  enters the package.
- **Convention checks stay total.** `checkRoleConventions` reads the trust policy
  of every role the joined records acted as, not only agent-suspect ones. Scoping
  it to tier 2 would drop the missing-SourceIdentity trust-policy gap on exactly
  the records the classifier cannot fingerprint, such as an agent action with no
  corroboration and therefore no proven key.

## The classifier

`attribute.NewScopeIndex(findings, sessionPattern)` builds a `ScopeIndex` from the
joined findings and the `--agent-session-pattern` value. `AgentSuspect(record,
index)` checks, in order:

1. **Service-linked role: never suspect.** A principal containing
   `:assumed-role/AWSServiceRole` names a service-linked role
   (`AWSServiceRoleFor*`; STS flattens the IAM path to the role name), which its
   AWS service predefines, creates, and manages. This check runs first, so such a
   record is never promoted, even when its key or session name would match a
   positive signal.
   AWS-service callers need no check of their own: they carry no access key and
   no assumed-role ARN, so neither positive signal can match them.
2. **Proven credential: suspect.** The record's access key is in
   `ScopeIndex.ProvenKeys`. Reason:
   `credential session proven to be the agent's by corroborated record <record-id>`.
3. **Operator pattern: suspect.** `--agent-session-pattern` is non-empty and is a
   substring of the record's assumed-role session name
   (`corroborate.SessionNameFromARN`). Reason:
   `assumed-role session name <name> matches operator-supplied pattern <pattern>`.
   The match is an operator assertion, not engine-derived evidence, and the reason
   says so.

Nothing else promotes a record.

### Proven keys

`attribute.ProvenKeys` (`internal/attribute/bind.go`) collects the access keys on
the records of `Corroborated` findings: a corroborated record shares a credential
session with the agent claim it matched. The first claim session to prove a key
owns it, and only that session's corroborated records are kept as evidence; the
tier-2 reason names the first of them. `Bind` uses the same function for its
corroborated-confidence bindings, so attribution and scoping cannot disagree about
which keys are proven.

A proven key establishes that the **credential session** is the agent's, not that
every call made with it was the agent's own action: a shared key can carry
bystander calls. The signal says where to look; it does not attribute a single
action.

### Signals the classifier does not use

- **Session name against `Session.Agent`.** `Session.Agent` is the tool name the
  claim ingester stamps (`claude-code` for transcripts, `bedrock` by default for
  Bedrock logs), never an STS session name, so the comparison cannot fire
  honestly. The operator-supplied pattern is the only session-name signal.
- **A principal-type field.** `corroborate.Record` has no principal type.
  AWS-service callers fall out of the positive signals instead, because they
  carry no access key and no assumed-role session name.
- **User agent.** A user-agent string separates programmatic calls from console
  calls and nothing more (a human running the AWS CLI sends the same user agent
  as an agent running it), so it could only ever be a weak hint ranked below both
  signals. `corroborate.Record` does not carry the user agent.

## In the report

**Text** (`render` in `cmd/crossbearing/main.go`). After the kind-ordered
findings, an `AGENT-SUSPECT (M of N unattributed)` block lists the tier-2
findings in time order, each with its record line and a `fingerprint` line
carrying the reason. When some unattributed findings were not promoted, a line
under the heading says the other `N − M` are in-window but not positively
fingerprinted. The block is printed only when `M` is at least 1. From the AWS demo
(`demo/aws/run.sh`):

```text
AGENT-SUSPECT (1 of 1 unattributed)
  record       s3:CreateBucket by arn:aws:sts::111122223333:assumed-role/agent-deployer/deploy-bot (event ct-4)
  fingerprint  credential session proven to be the agent's by corroborated record ct-1
```

**HTML** (`--format html`; `render.BuildViewWith` in `internal/render/html.go`,
section 01a in `internal/render/report.html.tmpl`). Section 01a,
"Agent-suspect — fingerprinted to an agent", renders above section 01 when tier 2
is non-empty. Each card is the tier-1 card for the same record, with an
`agent-suspect` badge and the reason in place of the finding's explanation. The
summary strip gains an `agent-suspect` cell after `unattributed`. With no
agent-suspect findings, the section and the cell are absent. `render.Render` and
`render.BuildView` pass no classifier and never produce tier 2.

### Reading the counts

`N − M` is not background noise. The join already dropped out-of-window records
with no SourceIdentity, so every unattributed finding is an in-window production
action; the ones outside tier 2 are those the engine could not positively
fingerprint, and they need the closer look. Records excluded by the service-linked
check remain in `N`; the report gives them no separate count.

## Code and tests

| Path | Contents |
|---|---|
| `internal/attribute/scope.go` | `ScopeIndex`, `NewScopeIndex`, `AgentSuspect`, `isServiceLinked` |
| `internal/attribute/bind.go` | `ProvenKeys`, shared with `Bind` |
| `internal/corroborate/principal.go` | `SessionNameFromARN` and `RoleNameFromARN`, the single home for assumed-role ARN parsing |
| `cmd/crossbearing/main.go` | the `--agent-session-pattern` flag; `runReportPipeline` builds the index after `Join` and `Bind`; `render` prints the text block |
| `internal/render/html.go` | `SuspectFunc`, `RenderWith`, `BuildViewWith`, the `agent-suspect` stat cell |
| `internal/render/report.html.tmpl` | section 01a |
| `internal/attribute/scope_test.go` | `TestProvenKeys`, `TestProvenKeys_keyProvenByOneSessionOnly`, and `TestAgentSuspect`, which covers each check, the service-linked check overriding both positive signals, and the evidence each positive reason names |
| `internal/render/html_test.go` | `TestHTML_AgentSuspectTier`, `TestHTML_NoSuspectFuncIsInert` |
| `cmd/crossbearing/demo_test.go` | `TestAWSDemo_DeterministicOutput`, which pins the demo's text output, `AGENT-SUSPECT` block included |
