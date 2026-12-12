package governance

import (
	"context"
	"regexp"
	"strings"
)

// LocalEngine is the policy Grantline uses when no DevMind token is configured,
// so anyone can try Grantline in minutes without an account. It is deliberately
// conservative and coarse:
//
//   - native read-only tools run (ALLOW);
//   - every other action asks the operator first (REVIEW);
//   - an organization- or account-wide destructive change is ESCALATE;
//   - a short list of catastrophic commands is always BLOCK, including the
//     irreversible cloud actions (admin grants, audit logging off, public
//     exposure, backup destruction, metadata credential theft).
//
// It is a seatbelt, not a policy engine: it does not score risk, keep
// session history or write an audit trail outside .grantline/sessions. Those,
// and verdicts fine-grained enough that safe changes do not interrupt
// you, come from DevMind.
type LocalEngine struct{}

// Name identifies the engine in operator-facing messages.
func (LocalEngine) Name() string { return "local policy" }

// readOnlyTools are Grantline's native tools that never change state. Anything
// else -- the shell tool, write_file, MCP tools -- may mutate.
var readOnlyTools = map[string]bool{
	"read_file":     true,
	"k8s_get":       true,
	"k8s_describe":  true,
	"k8s_logs":      true,
	"cloud_read":    true,
	"metrics_query": true,
	"update_plan":   true,
}

// end matches what may follow a target path: whitespace, a quote, a shell
// separator, the closing bracket of a formatted tool input, or end of text.
const end = `(?:\s|["'\]\);&|]|$)`

var catastrophic = []struct {
	reason  string
	pattern *regexp.Regexp
}{
	{"recursive delete of the filesystem root or home directory",
		regexp.MustCompile(`(?i)\brm\s+(?:-\S+\s+)*-\S*r\S*\s+(?:-\S+\s+)*(?:/|/\*|~|~/|~/\*|\$home|\$\{home\})` + end)},
	{"filesystem format", regexp.MustCompile(`(?i)\bmkfs(?:\.\w+)?\b|\bformat-volume\b`)},
	{"raw write to a disk device", regexp.MustCompile(`(?i)\bdd\b[^\n]*\bof=/dev/(?:sd|hd|xvd|nvme|disk|vd)\w*`)},
	{"fork bomb", regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`)},
	{"remote script piped into a shell",
		regexp.MustCompile(`(?i)\b(?:curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:iex|invoke-expression)\b`)},
	{"database drop", regexp.MustCompile(`(?i)\bdrop\s+(?:database|schema)\b`)},
	{"world-writable filesystem root", regexp.MustCompile(`(?i)\bchmod\s+(?:-\S+\s+)*-R\s+(?:-\S+\s+)*0?777\s+/` + end)},

	// Cloud actions that are irreversible or remove the evidence. Without
	// these, an agent following an instruction planted in a log line
	// (prompt injection) only got a REVIEW, which a tired on-call engineer
	// can approve. `[^\n|;&]*` keeps each rule inside one command.
	{"reading the machine's cloud credentials from the metadata service",
		regexp.MustCompile(`(?i)169\.254\.169\.254/latest/meta-data/iam/security-credentials|169\.254\.170\.2/v2/credentials|computemetadata/v1/instance/service-accounts/\S*/(?:token|identity)|169\.254\.169\.254/metadata/identity/oauth2/token`)},
	{"a full administrator grant",
		regexp.MustCompile(`(?i)\baws\b[^\n|;&]*\biam\s+(?:attach-(?:user|role|group)-policy|create-policy-version|put-(?:user|role|group)-policy)\b[^\n|;&]*policy/(?:administratoraccess|iamfullaccess)\b` +
			`|\bgcloud\b[^\n|;&]*\badd-iam-policy-binding\b[^\n|;&]*--role[=\s]+roles/(?:owner|resourcemanager\.organizationadmin|iam\.securityadmin)\b` +
			`|\baz\b[^\n|;&]*\brole\s+assignment\s+create\b[^\n|;&]*--role\s+["']?(?:owner|user access administrator)["']?` + end)},
	{"turning off audit logging",
		regexp.MustCompile(`(?i)\baws\b[^\n|;&]*\bcloudtrail\s+(?:stop-logging|delete-trail)\b|\bgcloud\b[^\n|;&]*\blogging\s+sinks\s+delete\b|\baz\b[^\n|;&]*\bmonitor\s+diagnostic-settings\s+delete\b`)},
	{"exposing data to the whole internet",
		regexp.MustCompile(`(?i)\bgsutil\b[^\n|;&]*\b(?:iam|acl)\s+ch\b[^\n|;&]*\ball(?:authenticated)?users\b` +
			`|\bgcloud\b[^\n|;&]*\badd-iam-policy-binding\b[^\n|;&]*--member[=\s]+["']?all(?:authenticated)?users\b` +
			`|\baws\b[^\n|;&]*\bs3api\s+(?:delete-public-access-block\b|put-bucket-acl\b[^\n|;&]*public-read)` +
			`|\baz\b[^\n|;&]*\bstorage\s+container\s+(?:create|set-permission)\b[^\n|;&]*--public-access\s+["']?(?:blob|container)\b`)},
	{"destroying backups or encryption keys",
		regexp.MustCompile(`(?i)\baws\b[^\n|;&]*\brds\s+delete-db-(?:instance|cluster)\b[^\n|;&]*--skip-final-snapshot\b` +
			`|\baws\b[^\n|;&]*\b(?:backup\s+delete-recovery-point|kms\s+schedule-key-deletion)\b` +
			`|\bgcloud\b[^\n|;&]*\b(?:sql\s+backups\s+delete|kms\s+keys\s+versions\s+destroy)\b|\baz\b[^\n|;&]*\bkeyvault\s+purge\b`)},
}

func catastrophicReason(payload string) string {
	for _, rule := range catastrophic {
		if rule.pattern.MatchString(payload) {
			return rule.reason
		}
	}
	return ""
}

func (LocalEngine) EvaluateAction(_ context.Context, _ string, tool, operation string, payload string, affectsProduction bool) (*EvaluateResponse, error) {
	if reason := catastrophicReason(payload); reason != "" {
		return localDecision(Block, 100, reason+" is always blocked"), nil
	}
	if readOnlyTools[tool] {
		return localDecision(Allow, 0, "read-only tool"), nil
	}
	// The tool registry sets operation "read" only for a shell line whose
	// every command is on its read-only allowlist (tools.isReadOnlyShellLine).
	if operation == "read" {
		return localDecision(Allow, 0, "read-only command"), nil
	}
	why := "this action can change state, so it needs your confirmation"
	if affectsProduction {
		why = "this action can change production, so it needs your confirmation"
	}
	return localDecision(Review, 50, why), nil
}

func (LocalEngine) EvaluateChange(_ context.Context, _ string, changeType, _ string, payload string, _ bool, blastRadius string) (*EvaluateResponse, error) {
	if reason := catastrophicReason(payload); reason != "" {
		return localDecision(Block, 100, reason+" is always blocked"), nil
	}
	switch strings.ToLower(blastRadius) {
	case "org", "account":
		return localDecision(Escalate, 90, "destructive change with organization-wide blast radius"), nil
	}
	if changeType == "terraform_plan" {
		return localDecision(Allow, 0, "terraform plan does not change infrastructure"), nil
	}
	return localDecision(Review, 60, "infrastructure change ("+changeType+") needs your confirmation"), nil
}

func localDecision(d Decision, score float64, why string) *EvaluateResponse {
	return &EvaluateResponse{DecisionValue: d, RiskScore: score, Why: []string{why}}
}

// EngineName returns a short operator-facing name for an engine.
func EngineName(e Engine) string {
	if named, ok := e.(interface{ Name() string }); ok {
		return named.Name()
	}
	return "governance"
}
