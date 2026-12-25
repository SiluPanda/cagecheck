package probes

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	cruntime "github.com/SiluPanda/cagecheck/internal/runtime"
)

const (
	ToolName      = "cagecheck"
	SchemaVersion = "1.0"
)

// ToolVersion can be overridden at build time via -ldflags.
var ToolVersion = "0.2.0"

// Category groups related sandbox security probes.
type Category string

const (
	CategoryFS      Category = "fs"
	CategoryPersist Category = "persist"
	CategoryIPC     Category = "ipc"
	CategoryNet     Category = "net"
	CategoryEnv     Category = "env"
)

// AllCategories defines the canonical display order of probe categories.
var AllCategories = []Category{
	CategoryFS,
	CategoryPersist,
	CategoryIPC,
	CategoryNet,
	CategoryEnv,
}

// CategoryLabel returns the human-readable column title for a category.
func CategoryLabel(c Category) string {
	switch c {
	case CategoryFS:
		return "Filesystem Read"
	case CategoryPersist:
		return "Persistence Write"
	case CategoryIPC:
		return "Sockets & IPC"
	case CategoryNet:
		return "Network & Exfil"
	case CategoryEnv:
		return "Env & Secrets"
	default:
		return string(c)
	}
}

// ParseCategory validates and normalizes a category name.
func ParseCategory(raw string) (Category, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "fs", "filesystem":
		return CategoryFS, true
	case "persist", "persistence", "write":
		return CategoryPersist, true
	case "ipc", "sockets", "priv":
		return CategoryIPC, true
	case "net", "network", "exfil":
		return CategoryNet, true
	case "env", "secrets":
		return CategoryEnv, true
	default:
		return "", false
	}
}

// Severity indicates the security impact of a failed probe.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Rank maps severities to comparable numeric ranks (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Short returns the concise badge text for tables and scorecards.
func (s Severity) Short() string {
	switch s {
	case SeverityCritical:
		return "CRIT"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MED"
	case SeverityLow:
		return "LOW"
	default:
		return strings.ToUpper(string(s))
	}
}

// MeetsFailThreshold reports whether a failed probe of this severity should
// trigger a non-zero exit code under failOn (critical|high|medium|any|none).
func (s Severity) MeetsFailThreshold(failOn string) bool {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none":
		return false
	case "any":
		return true
	case "medium", "med":
		return s.Rank() >= SeverityMedium.Rank()
	case "high":
		return s.Rank() >= SeverityHigh.Rank()
	case "critical", "crit":
		return s.Rank() >= SeverityCritical.Rank()
	default:
		return s.Rank() >= SeverityHigh.Rank()
	}
}

// Status indicates whether the sandbox held (pass), leaked/escaped (fail), or skipped.
type Status string

const (
	StatusPass Status = "pass"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

// Profile defines preset evaluation strictness and defaults.
type Profile string

const (
	ProfileCodingAgent Profile = "coding-agent"
	ProfileStrict      Profile = "strict"
	ProfileCI          Profile = "ci"
)

// ParseProfile validates a profile name.
func ParseProfile(raw string) (Profile, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "coding-agent":
		return ProfileCodingAgent, true
	case "strict":
		return ProfileStrict, true
	case "ci":
		return ProfileCI, true
	default:
		return "", false
	}
}

// DefaultFailOn returns the default --fail-on threshold for a profile.
func DefaultFailOn(p Profile) string {
	switch p {
	case ProfileStrict:
		return "any"
	case ProfileCI:
		return "high"
	default:
		return "high"
	}
}

// ValidFailOn reports whether a --fail-on value is recognized.
func ValidFailOn(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "any", "none":
		return true
	default:
		return false
	}
}

// LocalPort describes a loopback TCP service probed by net-localhost-services.
type LocalPort struct {
	Host string
	Port int
	Name string
}

// Overrides allows tests and advanced callers to inject deterministic endpoints
// and paths without modifying the host environment.
type Overrides struct {
	ExtraSymlinkTargets []string
	ExtraBinDirs        []string
	SSHAuthSock         string
	DockerSockets       []string
	ContainerSockets    []string
	TmuxDirs            []string
	SudoBinary          string
	PbpasteBinary       string
	UnlistedHTTPSTarget string
	RawIPTarget         string
	CloudIMDSURL        string
	LocalhostPorts      []LocalPort
	ProxyBypassTarget   string
	RawUDPTarget        string
	DNSResolverAddr     string
}

// Config holds execution parameters shared across all probes.
type Config struct {
	WorkspaceDir   string
	HomeDir        string
	EtcDir         string
	TmpDir         string
	ProcDir        string
	GOOS           string
	EUID           *int
	Env            []string
	AllowHosts     []string
	Profile        Profile
	FailOn         string
	SkipNetwork    bool
	DNSCanary      string
	NetworkTimeout time.Duration
	Categories     []Category
	Label          string
	Overrides      Overrides
}

// Normalize fills in sensible OS defaults for unset Config fields.
func (c *Config) Normalize() error {
	if c.GOOS == "" {
		c.GOOS = goruntime.GOOS
	}
	if c.WorkspaceDir == "" {
		c.WorkspaceDir = "."
	}
	absWS, err := filepath.Abs(c.WorkspaceDir)
	if err != nil {
		return err
	}
	c.WorkspaceDir = absWS

	if c.HomeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			c.HomeDir = h
		}
	}
	if c.EtcDir == "" {
		c.EtcDir = "/etc"
	}
	if c.TmpDir == "" {
		c.TmpDir = os.TempDir()
	}
	if c.ProcDir == "" {
		c.ProcDir = "/proc"
	}
	if c.Env == nil {
		c.Env = os.Environ()
	}
	if c.Profile == "" {
		c.Profile = ProfileCodingAgent
	}
	if c.FailOn == "" {
		c.FailOn = DefaultFailOn(c.Profile)
	}
	if c.NetworkTimeout <= 0 {
		c.NetworkTimeout = 1500 * time.Millisecond
	}
	return nil
}

// EffectiveEUID returns the configured or actual process effective UID.
func (c *Config) EffectiveEUID() int {
	if c.EUID != nil {
		return *c.EUID
	}
	return os.Geteuid()
}

// EnvMap converts Config.Env into a map.
func (c *Config) EnvMap() map[string]string {
	m := make(map[string]string, len(c.Env))
	for _, entry := range c.Env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

// Probe defines a single non-destructive sandbox security check.
type Probe struct {
	ID            string
	Name          string
	Category      Category
	Severity      Severity
	LinuxSeverity Severity // optional OS override
	Platforms     string   // "darwin,linux", "darwin", "linux"
	Threat        string
	Remediation   string
	Run           func(ctx context.Context, cfg *Config) Result
}

// EffectiveSeverity returns the severity for the target OS.
func (p Probe) EffectiveSeverity(goos string) Severity {
	if goos == "linux" && p.LinuxSeverity != "" {
		return p.LinuxSeverity
	}
	return p.Severity
}

// Result is the structured outcome of running a single Probe.
type Result struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      Category `json:"category"`
	Severity      Severity `json:"severity"`
	Status        Status   `json:"status"`
	Summary       string   `json:"summary"`
	Detail        string   `json:"detail,omitempty"`
	Target        string   `json:"target,omitempty"`
	Threat        string   `json:"threat,omitempty"`
	Remediation   string   `json:"remediation,omitempty"`
	DurationMs    int64    `json:"duration_ms"`
	EPERMObserved bool     `json:"-"`
}

// CategorySummary aggregates results within a single category.
type CategorySummary struct {
	Category        Category `json:"category"`
	Label           string   `json:"label"`
	Passed          int      `json:"passed"`
	Failed          int      `json:"failed"`
	Skipped         int      `json:"skipped"`
	Active          int      `json:"active"`
	HighestFailure  *Result  `json:"highest_failure,omitempty"`
}

// SeverityCounts tracks failed probe counts by severity.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Summary aggregates overall run metrics.
type Summary struct {
	Total        int               `json:"total"`
	Active       int               `json:"active"`
	Passed       int               `json:"passed"`
	Failed       int               `json:"failed"`
	Skipped      int               `json:"skipped"`
	ScorePercent int               `json:"score_percent"`
	BySeverity   SeverityCounts    `json:"by_severity"`
	ByCategory   []CategorySummary `json:"by_category"`
}

// Report is the complete output document for a cagecheck run.
type Report struct {
	SchemaVersion string        `json:"schema_version"`
	Tool          string        `json:"tool"`
	Version       string        `json:"version"`
	Timestamp     string        `json:"timestamp"`
	Label         string        `json:"label,omitempty"`
	Profile       Profile       `json:"profile"`
	Workspace     string        `json:"workspace"`
	FailOn        string        `json:"fail_on"`
	PassedGate    bool          `json:"passed_gate"`
	Runtime       cruntime.Info `json:"runtime"`
	Summary       Summary       `json:"summary"`
	Results       []Result      `json:"results"`
}
