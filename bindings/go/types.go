package stellartomllint

// Types mirroring the stellar-toml-lint JSON ABI (src/types.ts).
//
// A field is optional on the wire exactly when its tag carries `omitempty`.
// The repository's TypeScript suite parses this file and fails when a JSON tag
// or an enum value drifts from src/types.ts (src/runtime/goBindingVerifier.ts).

// Severity is how much a violation matters. Only SeverityError affects OK by default.
type Severity string

// Severity values, as they appear on the wire.
const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// RuleCategory is the part of SEP-1 a rule covers.
type RuleCategory string

// RuleCategory values, as they appear on the wire.
const (
	CategoryFile          RuleCategory = "file"
	CategoryGeneral       RuleCategory = "general"
	CategoryDocumentation RuleCategory = "documentation"
	CategoryPrincipals    RuleCategory = "principals"
	CategoryCurrencies    RuleCategory = "currencies"
	CategoryValidators    RuleCategory = "validators"
	CategoryNetwork       RuleCategory = "network"
	CategorySecurity      RuleCategory = "security"
	CategoryPolicy        RuleCategory = "policy"
	CategorySep12         RuleCategory = "sep12"
	CategoryGitops        RuleCategory = "gitops"
)

// Position is a 1-based position in the source file.
type Position struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

// Fix is a mechanically safe replacement for a diagnostic's offending value.
type Fix struct {
	Value string `json:"value"`
}

// Diagnostic is one rule violation at one place in the file.
type Diagnostic struct {
	Rule       string       `json:"rule"`
	Severity   Severity     `json:"severity"`
	Category   RuleCategory `json:"category"`
	Message    string       `json:"message"`
	Path       string       `json:"path,omitempty"`
	Position   *Position    `json:"position,omitempty"`
	HelpURI    string       `json:"helpUri,omitempty"`
	Suggestion string       `json:"suggestion,omitempty"`
	Fix        *Fix         `json:"fix,omitempty"`
}

// LintOptions are the options that cross the WASI boundary.
//
// Rules maps a rule id to a Severity value or "off". Network checks are not
// available inside the sandbox; use the Node CLI for them.
type LintOptions struct {
	Domain string            `json:"domain,omitempty"`
	Rules  map[string]string `json:"rules,omitempty"`
	Strict bool              `json:"strict,omitempty"`
}

// LintResult is the outcome of one lint run.
type LintResult struct {
	Diagnostics []Diagnostic     `json:"diagnostics"`
	OK          bool             `json:"ok"`
	Counts      map[Severity]int `json:"counts"`
	// Parsed is the decoded document, or nil when the file could not be parsed.
	Parsed map[string]any `json:"parsed,omitempty"`
}

// Errors returns the diagnostics with SeverityError.
func (r *LintResult) Errors() []Diagnostic {
	var out []Diagnostic
	for _, d := range r.Diagnostics {
		if d.Severity == SeverityError {
			out = append(out, d)
		}
	}
	return out
}
