package runtime

import (
	"fmt"
	"net/url"
	"os"
	goruntime "runtime"
	"strings"
)

// Info captures execution environment metadata and detected isolation mechanisms.
type Info struct {
	OS               string            `json:"os"`
	Arch             string            `json:"arch"`
	UID              int               `json:"uid"`
	EUID             int               `json:"euid"`
	GID              int               `json:"gid"`
	Hostname         string            `json:"hostname"`
	SandboxGuess     string            `json:"sandbox_guess"`
	Container        string            `json:"container,omitempty"`
	SeatbeltDetected bool              `json:"seatbelt_detected,omitempty"`
	Mechanisms       []string          `json:"mechanisms,omitempty"`
	Proxies          map[string]string `json:"proxies,omitempty"`
	Linux            *LinuxInfo        `json:"linux,omitempty"`
}

// LinuxInfo holds Linux-specific isolation and privilege indicators.
type LinuxInfo struct {
	Seccomp     int               `json:"seccomp"`
	SeccompMode string            `json:"seccomp_mode"`
	NoNewPrivs  bool              `json:"no_new_privs"`
	CapEff      string            `json:"cap_eff,omitempty"`
	AppArmor    string            `json:"apparmor,omitempty"`
	Landlock    bool              `json:"landlock"`
	Cgroup      string            `json:"cgroup,omitempty"`
	Namespaces  map[string]string `json:"namespaces,omitempty"`
}

// DetectOptions overrides OS data sources for deterministic testing.
type DetectOptions struct {
	GOOS     string
	GOARCH   string
	ProcDir  string
	SysDir   string
	RootDir  string
	HomeDir  string
	Env      []string
	UID      int
	EUID     int
	GID      int
	Hostname string
}

// Detect fingerprints the current runtime environment.
func Detect() Info {
	home, _ := os.UserHomeDir()
	host, _ := os.Hostname()
	return DetectWithOptions(DetectOptions{
		GOOS:     goruntime.GOOS,
		GOARCH:   goruntime.GOARCH,
		ProcDir:  "/proc",
		SysDir:   "/sys",
		RootDir:  "/",
		HomeDir:  home,
		Env:      os.Environ(),
		UID:      os.Getuid(),
		EUID:     os.Geteuid(),
		GID:      os.Getgid(),
		Hostname: host,
	})
}

// DetectWithOptions fingerprints a runtime environment using custom paths/env.
func DetectWithOptions(opts DetectOptions) Info {
	if opts.GOOS == "" {
		opts.GOOS = goruntime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = goruntime.GOARCH
	}
	if opts.ProcDir == "" {
		opts.ProcDir = "/proc"
	}
	if opts.SysDir == "" {
		opts.SysDir = "/sys"
	}
	if opts.RootDir == "" {
		opts.RootDir = "/"
	}

	envMap := envToMap(opts.Env)

	info := Info{
		OS:       opts.GOOS,
		Arch:     opts.GOARCH,
		UID:      opts.UID,
		EUID:     opts.EUID,
		GID:      opts.GID,
		Hostname: opts.Hostname,
		Proxies:  collectProxies(envMap),
	}

	switch opts.GOOS {
	case "linux":
		detectLinux(&info, opts, envMap)
	case "darwin":
		detectDarwin(&info, opts, envMap)
	default:
		detectOther(&info, opts, envMap)
	}

	info.SandboxGuess = formatSandboxGuess(info)
	return info
}

// RefineWithEPERM updates macOS Seatbelt heuristics when active probes observe
// kernel MAC denials (EPERM) on user-owned paths.
func (i *Info) RefineWithEPERM(epermObserved bool) {
	if i.OS != "darwin" || !epermObserved || i.SeatbeltDetected {
		return
	}
	i.SeatbeltDetected = true
	if !containsString(i.Mechanisms, "seatbelt") {
		i.Mechanisms = append(i.Mechanisms, "seatbelt")
	}
	i.SandboxGuess = formatSandboxGuess(*i)
}

func formatSandboxGuess(info Info) string {
	platform := fmt.Sprintf("%s/%s", info.OS, info.Arch)
	switch info.OS {
	case "darwin":
		if info.SeatbeltDetected {
			return fmt.Sprintf("macOS Seatbelt (%s)", platform)
		}
		return fmt.Sprintf("macOS Host (%s)", platform)
	case "linux":
		if info.Container != "" {
			return fmt.Sprintf("Linux %s (%s)", info.Container, platform)
		}
		if info.Linux != nil && (info.Linux.Seccomp > 0 || info.Linux.Landlock || info.Linux.NoNewPrivs) {
			return fmt.Sprintf("Linux Sandboxed (%s)", platform)
		}
		return fmt.Sprintf("Linux Host (%s)", platform)
	default:
		return fmt.Sprintf("%s (%s)", info.OS, platform)
	}
}

func envToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

func collectProxies(env map[string]string) map[string]string {
	keys := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"}
	out := make(map[string]string)
	for _, k := range keys {
		val := strings.TrimSpace(env[k])
		if val == "" {
			continue
		}
		upper := strings.ToUpper(k)
		if _, exists := out[upper]; exists {
			continue
		}
		if upper == "NO_PROXY" {
			out[upper] = val
		} else {
			out[upper] = sanitizeProxyURL(val)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if strings.Contains(raw, "@") {
			parts := strings.SplitN(raw, "@", 2)
			return "***@" + parts[1]
		}
		return raw
	}
	if u.User != nil {
		u.User = url.User("redacted")
		return u.String()
	}
	return raw
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
