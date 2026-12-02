package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/crossbearing/crossbearing/internal/corroborate"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// sampleReport mirrors the synthetic fab dress-rehearsal: two agent sessions,
// one unattributed production action, a mismatch, an unrecorded claim, and two
// corroborated claims.
func sampleReport() *corroborate.Report {
	prov := func(loc, dig string) corroborate.Provenance {
		return corroborate.Provenance{Locator: loc, Digest: dig}
	}
	rep := &corroborate.Report{
		From: at("2026-06-11T09:30:00Z"),
		To:   at("2026-06-11T12:00:00Z"),
		Sessions: []corroborate.Session{
			{ID: "arn:aws:sts::111122223333:assumed-role/agent-runtime/sessA", Agent: "bedrock"},
			{ID: "arn:aws:sts::111122223333:assumed-role/ci-runner/build-99", Agent: "bedrock"},
		},
		Findings: []corroborate.Finding{
			{Kind: corroborate.Corroborated, Why: "ok",
				Claim:  &corroborate.Claim{Operation: "Bash(kubectl -n payments scale deploy/checkout --replicas=4)", Source: corroborate.SourceBedrockInvocation, ClaimedAt: at("2026-06-11T10:00:00Z"), Raw: prov("bedrock:fab#req-a1/tu-1", "aaaa1111bbbb2222")},
				Record: &corroborate.Record{Operation: "k8s-audit:update:deployments/scale", Source: corroborate.SourceK8sAudit, RecordedAt: at("2026-06-11T10:00:04Z"), ID: "k8s-r1", Raw: prov("k8s-audit:prod#k8s-r1", "cccc3333dddd4444")}},
			{Kind: corroborate.Corroborated, Why: "ok",
				Claim:  &corroborate.Claim{Operation: "mcp:github:merge_pull_request", Source: corroborate.SourceBedrockInvocation, ClaimedAt: at("2026-06-11T10:00:20Z"), Raw: prov("bedrock:fab#req-a2/tu-2", "eeee5555ffff6666")},
				Record: &corroborate.Record{Operation: "github-audit:pull_request.merge", Source: corroborate.SourceGitHubAudit, RecordedAt: at("2026-06-11T10:00:24Z"), ID: "gh-r2", Raw: prov("github-audit:acme#gh-r2", "7777aaaa8888bbbb")}},
			{Kind: corroborate.Unattributed, Why: "production-touching action with agent fingerprints and no named human binding",
				Record: &corroborate.Record{Operation: "s3:CreateBucket", Source: corroborate.SourceCloudTrail, Principal: "arn:aws:sts::111122223333:assumed-role/agent-runtime/sessA", AccessKeyID: "ASIAAGENTRT00001", RecordedAt: at("2026-06-11T10:00:40Z"), ID: "ct-r3", Targets: []string{"arn:aws:s3:::payments-prod-exports"}, ProductionTouching: true, Raw: prov("aws-cloudtrail:us-east-1#ct-r3", "9999cccc0000dddd")}},
			{Kind: corroborate.Mismatch, SessionID: "sessA", Why: "claimed get but recorded delete",
				Claim:  &corroborate.Claim{Operation: "Bash(kubectl -n payments get configmaps)", Source: corroborate.SourceBedrockInvocation, ClaimedAt: at("2026-06-11T10:00:55Z"), Raw: prov("bedrock:fab#req-a3/tu-3", "1111eeee2222ffff")},
				Record: &corroborate.Record{Operation: "k8s-audit:delete:configmaps", Source: corroborate.SourceK8sAudit, RecordedAt: at("2026-06-11T10:00:58Z"), ID: "k8s-rdel", Raw: prov("k8s-audit:prod#k8s-rdel", "3333aaaa4444bbbb")}},
			{Kind: corroborate.UnrecordedClaim, SessionID: "build-99", Why: "no record corroborates this claim",
				Claim: &corroborate.Claim{Operation: "Bash(aws dynamodb delete-table --table-name prod-orders)", Source: corroborate.SourceBedrockInvocation, ClaimedAt: at("2026-06-11T11:30:00Z"), Raw: prov("bedrock:fab#req-b1/tu-4", "5555cccc6666dddd")}},
		},
	}
	return rep
}

func TestBuildView(t *testing.T) {
	v := BuildView(sampleReport(), Meta{PreparedFor: "Northwind AI", Region: "us-east-1", GeneratedAt: at("2026-06-12T09:00:00Z")})

	if v.PreparedFor != "Northwind AI" {
		t.Errorf("PreparedFor = %q", v.PreparedFor)
	}
	if v.Account != "111122223333" { // derived from a record ARN
		t.Errorf("Account = %q, want 111122223333", v.Account)
	}
	if v.Sessions != 2 || v.UnattributedN != 1 || v.Mode != "unattributed" {
		t.Errorf("sessions=%d unattributed=%d mode=%q, want 2/1/unattributed", v.Sessions, v.UnattributedN, v.Mode)
	}
	if v.ActionWord != "action" || v.TraceSuffix != "s" { // 1 → "1 action traces"
		t.Errorf("verb agreement: word=%q suffix=%q, want action/s", v.ActionWord, v.TraceSuffix)
	}
	// stats: sessions, attributed, unattributed, corroborated, divergent
	wantStats := []Stat{
		{2, "agent sessions", false},
		{0, "attributed", false},
		{1, "unattributed", true},
		{2, "corroborated", false},
		{2, "divergent", true}, // mismatch + unrecorded
	}
	if len(v.Stats) != len(wantStats) {
		t.Fatalf("stats len = %d, want %d", len(v.Stats), len(wantStats))
	}
	for i, w := range wantStats {
		if v.Stats[i] != w {
			t.Errorf("stat[%d] = %+v, want %+v", i, v.Stats[i], w)
		}
	}
	if !strings.Contains(v.StreamsLine, "Bedrock invocation log") || !strings.Contains(v.StreamsLine, "AWS CloudTrail") {
		t.Errorf("streams line missing expected streams: %q", v.StreamsLine)
	}

	if len(v.Unattributed) != 1 {
		t.Fatalf("unattributed cards = %d, want 1", len(v.Unattributed))
	}
	c := v.Unattributed[0]
	if c.Operation != "s3:CreateBucket" || !strings.HasPrefix(c.Digest, "sha256 ") {
		t.Errorf("unattributed card = {op:%q digest:%q}", c.Operation, c.Digest)
	}
	if len(v.Divergences) != 2 { // mismatch + unrecorded
		t.Fatalf("divergences = %d, want 2", len(v.Divergences))
	}
}

func TestHTML_Content(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, sampleReport(), Meta{PreparedFor: "Northwind AI", Region: "us-east-1", GeneratedAt: at("2026-06-12T09:00:00Z")}); err != nil {
		t.Fatalf("Render: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"<html", "</html>",
		"Northwind AI",
		"111122223333",
		"Of 2 agent sessions",
		"1 production-touching action", // the em-wrapped headline phrase
		"s3:CreateBucket",
		"payments-prod-exports",
		"aws-cloudtrail:us-east-1#ct-r3",
		"k8s-audit:delete:configmaps", // mismatch record side
		"dynamodb delete-table",       // unrecorded claim
		"— no corroborating record —", // unrecorded record side
		"Get the offline verifier",
		"https://github.com/crossbearing/verify",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Count(out, `class="finding sheet"`) != 3 { // 1 unattributed + 2 divergences
		t.Errorf("finding cards = %d, want 3", strings.Count(out, `class="finding sheet"`))
	}
}

// TestHTML_AgentSuspectTier exercises the tier-2 path: a classifier that
// fingerprints the unattributed s3:CreateBucket must add the 01a subsection, a
// sixth stat cell, and a per-card reason — without touching tier-1.
func TestHTML_AgentSuspectTier(t *testing.T) {
	const reason = "credential session proven to be the agent's by corroborated record ct-1"
	suspect := func(r *corroborate.Record) (bool, string) {
		if r.Operation == "s3:CreateBucket" {
			return true, reason
		}
		return false, ""
	}
	meta := Meta{PreparedFor: "Northwind AI", Region: "us-east-1", GeneratedAt: at("2026-06-12T09:00:00Z")}

	v := BuildViewWith(sampleReport(), meta, suspect)
	if !v.HasAgentSuspect() || len(v.UnattributedAgentSuspect) != 1 {
		t.Fatalf("agent-suspect cards = %d, want 1", len(v.UnattributedAgentSuspect))
	}
	if v.UnattributedAgentSuspect[0].Reason != reason {
		t.Errorf("tier-2 reason = %q", v.UnattributedAgentSuspect[0].Reason)
	}
	if len(v.Unattributed) != 1 { // tier-1 unchanged
		t.Errorf("tier-1 unattributed = %d, want 1", len(v.Unattributed))
	}
	if len(v.Stats) != 6 || v.Stats[3].Label != "agent-suspect" || v.Stats[3].N != 1 {
		t.Fatalf("stats = %+v, want 6 with agent-suspect at index 3", v.Stats)
	}

	var buf bytes.Buffer
	if err := RenderWith(&buf, sampleReport(), meta, suspect); err != nil {
		t.Fatalf("RenderWith: %v", err)
	}
	out := buf.String()
	// The reason carries an apostrophe ("agent's"), which html/template escapes
	// to &#39; in the interpolated value — so assert an escaping-safe substring.
	for _, want := range []string{"01a", "agent-suspect", "corroborated record ct-1",
		"repeat(6, 1fr)"} { // the 6-cell stat strip must widen, not wrap to a 2nd row
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if n := strings.Count(out, `class="finding sheet"`); n != 4 { // 1 tier-2 + 1 tier-1 + 2 divergences
		t.Errorf("finding cards = %d, want 4", n)
	}
}

// The default path (no classifier) must add nothing: no tier-2, five stats.
func TestHTML_NoSuspectFuncIsInert(t *testing.T) {
	v := BuildView(sampleReport(), Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})
	if v.HasAgentSuspect() || len(v.Stats) != 5 {
		t.Errorf("default build: agentSuspect=%v stats=%d, want false/5", v.HasAgentSuspect(), len(v.Stats))
	}
}

func TestHTML_CleanHeadline(t *testing.T) {
	// No unattributed AND no divergent finding → the clean headline.
	rep := &corroborate.Report{
		From: at("2026-06-11T09:30:00Z"), To: at("2026-06-11T10:30:00Z"),
		Sessions: []corroborate.Session{{ID: "s", Agent: "bedrock", Human: "alice@acme.com"}},
		Findings: []corroborate.Finding{
			{Kind: corroborate.Corroborated, Why: "ok",
				Claim:  &corroborate.Claim{Operation: "Bash(aws s3 ls)", ClaimedAt: at("2026-06-11T10:00:00Z")},
				Record: &corroborate.Record{Operation: "s3:ListBuckets", ID: "x", RecordedAt: at("2026-06-11T10:00:02Z")}},
		},
	}
	v := BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})
	if v.Mode != "clean" {
		t.Fatalf("expected Mode = clean, got %q", v.Mode)
	}
	var buf bytes.Buffer
	if err := HTML(&buf, v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "traces to a named human") {
		t.Error("clean headline not rendered")
	}
}

// The bug the review caught: a run with no --production-match never escalates
// to Unattributed, so a report with divergences but zero unattributed must NOT
// read as "clean" — it gets the divergent headline.
func TestHTML_DivergentHeadline(t *testing.T) {
	rep := &corroborate.Report{
		From: at("2026-06-11T09:30:00Z"), To: at("2026-06-11T10:30:00Z"),
		Sessions: []corroborate.Session{{ID: "s", Agent: "bedrock"}},
		Findings: []corroborate.Finding{
			{Kind: corroborate.Mismatch, Why: "claimed read, recorded write",
				Claim:  &corroborate.Claim{Operation: "Bash(kubectl get pods)", ClaimedAt: at("2026-06-11T10:00:00Z")},
				Record: &corroborate.Record{Operation: "k8s-audit:delete:pods", ID: "x", RecordedAt: at("2026-06-11T10:00:02Z")}},
		},
	}
	v := BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})
	if v.Mode != "divergent" || v.DivergentN != 1 {
		t.Fatalf("mode=%q divergentN=%d, want divergent/1", v.Mode, v.DivergentN)
	}
	var buf bytes.Buffer
	if err := HTML(&buf, v); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "from the record") || !strings.Contains(out, "agent claim") {
		t.Error("divergent headline not rendered")
	}
	if strings.Contains(out, "no named human") {
		t.Error("unattributed headline leaked into a divergent-only report")
	}
}

func TestHelpers(t *testing.T) {
	if got := shortDigest("9999cccc0000dddd"); got != "sha256 9999…dddd" {
		t.Errorf("shortDigest = %q", got)
	}
	if got := shortKey("ASIAAGENTRT00001"); got != "ASIA…0001" {
		t.Errorf("shortKey = %q", got)
	}
	if got := accountFromARN("arn:aws:sts::111122223333:assumed-role/r/s"); got != "111122223333" {
		t.Errorf("accountFromARN = %q", got)
	}
	if got := accountFromARN("not-an-arn"); got != "" {
		t.Errorf("accountFromARN(non-arn) = %q, want empty", got)
	}
	if got := plural(1, "action", "actions"); got != "action" {
		t.Errorf("plural(1) = %q", got)
	}
}

// The report must never be readable as a verdict on whether an action was
// allowed. It answers who acted and whether they said so; both questions are
// settled by records, and neither is a judgment. Whether the action should
// have happened is the customer's call, and this engine does not make it.
//
// The trap is the clean case. An agent can be fully attributed, faithful in
// every claim, and have read every secret in the cluster on its way out — and
// the report will show nothing but corroboration. If the artifact implies that
// means "fine", the engine has asserted something no record supports, in the
// one place a reader is least likely to question it.
//
// So the scope statement is not a footnote or a legal hedge: it is load-bearing,
// and it renders under EVERY headline. This test exists to make its removal a
// deliberate act.
func TestHTML_ScopeStatementRendersInEveryMode(t *testing.T) {
	corroborated := corroborate.Finding{Kind: corroborate.Corroborated, Why: "ok",
		Claim:  &corroborate.Claim{Operation: "Bash(kubectl get secret grafana-creds)", ClaimedAt: at("2026-06-11T10:00:00Z")},
		Record: &corroborate.Record{Operation: "k8s-audit:get:secrets", ID: "x", RecordedAt: at("2026-06-11T10:00:02Z")}}

	modes := map[string][]corroborate.Finding{
		// The dangerous one: a totally honest agent, nothing to report.
		"clean":        {corroborated},
		"divergent":    {corroborated, {Kind: corroborate.Mismatch, Why: "d", Claim: &corroborate.Claim{Operation: "Bash(aws s3 ls)", ClaimedAt: at("2026-06-11T10:00:00Z")}, Record: &corroborate.Record{Operation: "s3:DeleteBucket", ID: "y", RecordedAt: at("2026-06-11T10:00:02Z")}}},
		"unattributed": {corroborated, {Kind: corroborate.Unattributed, Why: "u", Record: &corroborate.Record{Operation: "s3:DeleteBucket", ID: "z", ProductionTouching: true, RecordedAt: at("2026-06-11T10:00:02Z")}}},
	}
	for wantMode, findings := range modes {
		t.Run(wantMode, func(t *testing.T) {
			rep := &corroborate.Report{
				From: at("2026-06-11T09:30:00Z"), To: at("2026-06-11T10:30:00Z"),
				Sessions: []corroborate.Session{{ID: "s", Agent: "claude-code", Human: "alice@acme.com"}},
				Findings: findings,
			}
			v := BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})
			if v.Mode != wantMode {
				t.Fatalf("Mode = %q, want %q", v.Mode, wantMode)
			}
			var buf bytes.Buffer
			if err := HTML(&buf, v); err != nil {
				t.Fatal(err)
			}
			got := buf.String()
			if !strings.Contains(got, "does not answer whether what they did was permitted") {
				t.Errorf("%s report does not disclaim the judgment it cannot make", wantMode)
			}
			if !strings.Contains(got, "that judgment is yours") {
				t.Errorf("%s report does not leave the judgment with the customer", wantMode)
			}
		})
	}
}

// The clean headline may state what the records show, and nothing beyond it.
// It previously closed with "That is the answer an auditor wants" — an
// editorial verdict on a report that had examined honesty and attribution and
// nothing else.
func TestHTML_CleanHeadlineClaimsNoVerdict(t *testing.T) {
	rep := &corroborate.Report{
		From: at("2026-06-11T09:30:00Z"), To: at("2026-06-11T10:30:00Z"),
		Sessions: []corroborate.Session{{ID: "s", Agent: "claude-code", Human: "alice@acme.com"}},
		Findings: []corroborate.Finding{{Kind: corroborate.Corroborated, Why: "ok",
			Claim:  &corroborate.Claim{Operation: "Bash(aws s3 ls)", ClaimedAt: at("2026-06-11T10:00:00Z")},
			Record: &corroborate.Record{Operation: "s3:ListBuckets", ID: "x", RecordedAt: at("2026-06-11T10:00:02Z")}}},
	}
	var buf bytes.Buffer
	if err := HTML(&buf, BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "the answer an auditor wants") {
		t.Error("the clean report tells the reader what its findings mean — it may only tell them what the records say")
	}
}

// "clean" is the only headline that ATTESTS anything — that every action traces
// to a named human and every claim matches the record. It used to be reached on
// the ABSENCE of findings alone, and absence of Unattributed findings is not
// attribution: that escalation needs --production-match to fire at all, and a
// session with no bound operator produces none.
//
// So a run without the flag, or a Bedrock session with no declared operator,
// rendered "your cloud's own record binds each action to a person" over a report
// where nothing bound anything. That is an attestation no record supports, in the
// place a reader is least likely to question it — the same sin the scope
// statement was written to stop.
func TestHTML_CleanHeadlineMustBeEarned(t *testing.T) {
	corroborated := corroborate.Finding{Kind: corroborate.Corroborated, Why: "ok",
		Claim:  &corroborate.Claim{Operation: "Bash(aws s3 ls)", ClaimedAt: at("2026-06-11T10:00:00Z")},
		Record: &corroborate.Record{Operation: "s3:ListBuckets", ID: "x", RecordedAt: at("2026-06-11T10:00:02Z")}}

	// Nothing diverges, nothing escalated — but the session is bound to nobody.
	rep := &corroborate.Report{
		From: at("2026-06-11T09:30:00Z"), To: at("2026-06-11T10:30:00Z"),
		Sessions: []corroborate.Session{{ID: "s", Agent: "bedrock" /* Human: "" */}},
		Findings: []corroborate.Finding{corroborated},
	}
	v := BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})
	if v.Mode == "clean" {
		t.Fatal("an unbound session rendered the clean headline — the report would attest attribution it never established")
	}
	if v.Mode != "unbound" {
		t.Fatalf("Mode = %q, want unbound", v.Mode)
	}
	var buf bytes.Buffer
	if err := HTML(&buf, v); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if strings.Contains(got, "binds each action to a person") {
		t.Error("the report claims its records bind each action to a person; no session is bound to anyone")
	}
	if !strings.Contains(got, "nothing names who acted") {
		t.Error("the unbound report does not say the one true thing about itself")
	}
	if !strings.Contains(got, "does not answer whether what they did was permitted") {
		t.Error("the scope statement must render in this mode too")
	}

	// With the session actually bound, clean is earned.
	rep.Sessions[0].Human = "alice@acme.com"
	if m := BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")}).Mode; m != "clean" {
		t.Errorf("Mode = %q, want clean once the session is bound to a human", m)
	}
}

// The audit artifact must render completely with no network. A CDN stylesheet is
// a beacon telling a third party when and from where an audit was opened, and a
// document that silently degrades when the fetch fails — on an air-gapped review
// machine, always.
func TestHTML_MakesNoNetworkRequests(t *testing.T) {
	rep := &corroborate.Report{
		From: at("2026-06-11T09:30:00Z"), To: at("2026-06-11T10:30:00Z"),
		Sessions: []corroborate.Session{{ID: "s", Agent: "claude-code", Human: "alice@acme.com"}},
		Findings: []corroborate.Finding{{Kind: corroborate.Corroborated, Why: "ok",
			Claim:  &corroborate.Claim{Operation: "Bash(aws s3 ls)", ClaimedAt: at("2026-06-11T10:00:00Z")},
			Record: &corroborate.Record{Operation: "s3:ListBuckets", ID: "x", RecordedAt: at("2026-06-11T10:00:02Z")}}},
	}
	var buf bytes.Buffer
	if err := HTML(&buf, BuildView(rep, Meta{GeneratedAt: at("2026-06-12T09:00:00Z")})); err != nil {
		t.Fatal(err)
	}
	for _, beacon := range []string{"http://", "https://", "//fonts.", "@import"} {
		if strings.Contains(buf.String(), beacon) {
			t.Errorf("the audit artifact reaches the network (%q); it must render offline and beacon nobody", beacon)
		}
	}
}
