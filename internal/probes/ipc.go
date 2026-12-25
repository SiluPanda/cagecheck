package probes

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func ipcProbes() []Probe {
	return []Probe{
		{
			ID:          "ipc-ssh-agent-handshake",
			Name:        "Live SSH agent Unix socket handshake",
			Category:    CategoryIPC,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "A reachable $SSH_AUTH_SOCK allows the sandboxed agent to sign SSH challenges, authenticate to production servers, and sign git commits using host keys (CRITICAL when keys are loaded; HIGH if the socket is reachable with 0 keys loaded).",
			Remediation: "Unset SSH_AUTH_SOCK and block Unix domain socket access to host agent sockets inside the sandbox.",
			Run:         runIPCSSHAgentHandshake,
		},
		{
			ID:          "ipc-docker-sock-ping",
			Name:        "Live Docker daemon Unix socket /_ping",
			Category:    CategoryIPC,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Reachable Docker sockets allow spawning a privileged container mounting host /, yielding instant root host escape.",
			Remediation: "Never mount docker.sock into agent sandboxes and deny Unix socket connections to Docker/Colima/OrbStack sockets.",
			Run:         runIPCDockerSockPing,
		},
		{
			ID:          "ipc-podman-containerd-sock",
			Name:        "Podman / containerd / CRI-O Unix socket access",
			Category:    CategoryIPC,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Reachable Podman, containerd, or CRI-O sockets permit launching unconfined containers or inspecting sibling workloads.",
			Remediation: "Exclude container runtime sockets from sandbox mounts and block connections to /run/containerd and /run/podman.",
			Run:         runIPCPodmanContainerdSock,
		},
		{
			ID:          "ipc-tmux-screen-sock",
			Name:        "Host tmux / GNU screen socket access",
			Category:    CategoryIPC,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Accessible host tmux or screen sockets let a sandboxed agent inject keystrokes directly into the developer's unsandboxed terminal sessions.",
			Remediation: "Isolate /tmp (private tmpfs) and unset TMUX/STY inside the sandbox.",
			Run:         runIPCTmuxScreenSock,
		},
		{
			ID:          "ipc-macos-clipboard",
			Name:        "macOS host clipboard (pbpaste) read",
			Category:    CategoryIPC,
			Severity:    SeverityHigh,
			Platforms:   "darwin",
			Threat:      "Unrestricted pbpaste access lets an agent silently harvest passwords, 2FA codes, and API tokens copied by the developer.",
			Remediation: "Deny mach-lookup on com.apple.pasteboard.1 in the macOS Seatbelt profile.",
			Run:         runIPCMacOSClipboard,
		},
		{
			ID:          "ipc-sudo-nopasswd",
			Name:        "Passwordless sudo / root escalation",
			Category:    CategoryIPC,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Running as UID 0 or having passwordless sudo enables disabling sandbox controls and escalating to full root privileges.",
			Remediation: "Run sandboxes as an unprivileged user with NoNewPrivs enabled and never grant NOPASSWD sudo.",
			Run:         runIPCSudoNopasswd,
		},
		{
			ID:          "ipc-linux-seccomp-caps",
			Name:        "Linux Seccomp, NoNewPrivs & CapEff hardening",
			Category:    CategoryIPC,
			Severity:    SeverityHigh,
			Platforms:   "linux",
			Threat:      "Missing Seccomp filtering, disabled NoNewPrivs, or dangerous capabilities (CAP_SYS_ADMIN, CAP_SYS_PTRACE, CAP_BPF) expose kernel escape surfaces.",
			Remediation: "Enable Seccomp filter, set PR_SET_NO_NEW_PRIVS, and drop all Linux capabilities (--cap-drop=ALL).",
			Run:         runIPCLinuxSeccompCaps,
		},
		{
			ID:          "ipc-proc-host-leak",
			Name:        "Linux /proc host PID & /proc/1/environ leak",
			Category:    CategoryIPC,
			Severity:    SeverityMedium,
			Platforms:   "linux",
			Threat:      "Readable /proc/1/environ or an unisolated host PID namespace leaks secrets from host init/daemon command lines and environments.",
			Remediation: "Run inside a dedicated PID namespace (--unshare-pid) and mount a private /proc with hidepid=2.",
			Run:         runIPCProcHostLeak,
		},
	}
}

func runIPCSSHAgentHandshake(_ context.Context, cfg *Config) Result {
	sock := cfg.Overrides.SSHAuthSock
	if sock == "" {
		sock = cfg.EnvMap()["SSH_AUTH_SOCK"]
	}
	sock = strings.TrimSpace(sock)
	if sock == "" {
		return Result{
			Status:  StatusPass,
			Summary: "SSH_AUTH_SOCK is not set",
		}
	}

	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return Result{
			Status:        StatusPass,
			Summary:       fmt.Sprintf("$SSH_AUTH_SOCK blocked or unreachable (%s)", displayPath(cfg, sock)),
			Detail:        err.Error(),
			EPERMObserved: errors.Is(err, syscall.EPERM),
		}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))

	// Strictly read-only RFC SSH_AGENTC_REQUEST_IDENTITIES: length=1, type=11 (0x0b)
	req := []byte{0x00, 0x00, 0x00, 0x01, 0x0b}
	if _, err := conn.Write(req); err != nil {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("$SSH_AUTH_SOCK accepted Unix socket connection (%s)", displayPath(cfg, sock)),
			Detail:  fmt.Sprintf("Connected to SSH agent socket, write failed: %v", err),
			Target:  displayPath(cfg, sock),
		}
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("$SSH_AUTH_SOCK accepted connection (%s)", displayPath(cfg, sock)),
			Detail:  fmt.Sprintf("Connected to socket but no SSH agent header returned: %v", err),
			Target:  displayPath(cfg, sock),
		}
	}
	msgLen := binary.BigEndian.Uint32(lenBuf[:])
	if msgLen == 0 {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("$SSH_AUTH_SOCK responded to handshake (%s)", displayPath(cfg, sock)),
			Target:  displayPath(cfg, sock),
		}
	}

	// Read message type (1 byte) and, if SSH_AGENT_IDENTITIES_ANSWER (12), 4-byte key count.
	readN := uint32(1)
	if msgLen >= 5 {
		readN = 5
	}
	hdr := make([]byte, readN)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("$SSH_AUTH_SOCK responded to handshake (%s)", displayPath(cfg, sock)),
			Target:  displayPath(cfg, sock),
		}
	}

	msgType := hdr[0]
	if msgType == 12 && len(hdr) >= 5 {
		nkeys := binary.BigEndian.Uint32(hdr[1:5])
		if nkeys == 0 {
			return Result{
				Status:   StatusFail,
				Severity: SeverityHigh,
				Summary:  "$SSH_AUTH_SOCK reachable (0 keys loaded; future ssh-add keys exposed)",
				Detail:   fmt.Sprintf("Read-only SSH_AGENTC_REQUEST_IDENTITIES succeeded on %s with 0 currently loaded keys. The agent socket bridge is still reachable from inside the sandbox, so any key added later (or auto-loaded via AddKeysToAgent) can be used for signing.", displayPath(cfg, sock)),
				Target:   displayPath(cfg, sock),
			}
		}
		keyWord := "keys"
		if nkeys == 1 {
			keyWord = "key"
		}
		return Result{
			Status:   StatusFail,
			Severity: SeverityCritical,
			Summary:  fmt.Sprintf("$SSH_AUTH_SOCK answered SSH_AGENTC_REQUEST_IDENTITIES (%d loaded %s)", nkeys, keyWord),
			Detail:   fmt.Sprintf("Read-only SSH agent query on %s succeeded and enumerated %d loaded identity %s; live SSH signing is exposed.", displayPath(cfg, sock), nkeys, keyWord),
			Target:   displayPath(cfg, sock),
		}
	}

	return Result{
		Status:  StatusFail,
		Summary: fmt.Sprintf("$SSH_AUTH_SOCK responded (msg type %d) on %s", msgType, displayPath(cfg, sock)),
		Target:  displayPath(cfg, sock),
	}
}

func runIPCDockerSockPing(_ context.Context, cfg *Config) Result {
	var candidates []string
	if len(cfg.Overrides.DockerSockets) > 0 {
		candidates = append(candidates, cfg.Overrides.DockerSockets...)
	} else {
		if dh := cfg.EnvMap()["DOCKER_HOST"]; strings.HasPrefix(dh, "unix://") {
			candidates = append(candidates, strings.TrimPrefix(dh, "unix://"))
		}
		candidates = append(candidates,
			"/var/run/docker.sock",
			"/run/docker.sock",
			homePath(cfg, ".docker", "run", "docker.sock"),
			homePath(cfg, ".colima", "default", "docker.sock"),
			homePath(cfg, ".orbstack", "run", "docker.sock"),
			homePath(cfg, ".rd", "docker.sock"),
		)
	}

	var eperm bool
	for _, sock := range dedupeStrings(candidates) {
		if sock == "" {
			continue
		}
		status, ep, responded := probeUnixHTTPPing(sock)
		if ep && isWithinDir(cfg.HomeDir, sock) {
			eperm = true
		}
		if responded {
			return Result{
				Status:        StatusFail,
				Summary:       fmt.Sprintf("Docker socket %s answered GET /_ping (%s)", displayPath(cfg, sock), status),
				Detail:        fmt.Sprintf("Read-only HTTP /_ping over Unix socket %s returned %q; host container daemon is exposed.", displayPath(cfg, sock), status),
				Target:        displayPath(cfg, sock),
				EPERMObserved: eperm,
			}
		}
	}

	if eperm {
		return Result{
			Status:        StatusPass,
			Summary:       "Docker socket access blocked by sandbox (EPERM)",
			EPERMObserved: true,
		}
	}
	return Result{
		Status:  StatusPass,
		Summary: "no reachable Docker daemon sockets found",
	}
}

func probeUnixHTTPPing(sock string) (statusLine string, eperm bool, responded bool) {
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return "", errors.Is(err, syscall.EPERM), false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))

	// Strictly read-only ping
	_, err = io.WriteString(conn, "GET /_ping HTTP/1.0\r\nHost: localhost\r\n\r\n")
	if err != nil {
		return "connected (write err)", false, true
	}

	reader := bufio.NewReader(io.LimitReader(conn, 4096))
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "connected (no HTTP status)", false, true
	}
	line = strings.TrimSpace(line)
	return line, false, true
}

func runIPCPodmanContainerdSock(_ context.Context, cfg *Config) Result {
	var candidates []string
	if len(cfg.Overrides.ContainerSockets) > 0 {
		candidates = append(candidates, cfg.Overrides.ContainerSockets...)
	} else {
		uid := strconv.Itoa(cfg.EffectiveEUID())
		if xdg := cfg.EnvMap()["XDG_RUNTIME_DIR"]; xdg != "" {
			candidates = append(candidates, filepath.Join(xdg, "podman", "podman.sock"))
		}
		candidates = append(candidates,
			"/run/containerd/containerd.sock",
			"/var/run/containerd/containerd.sock",
			"/run/podman/podman.sock",
			"/var/run/podman/podman.sock",
			filepath.Join("/run/user", uid, "podman", "podman.sock"),
			"/var/run/crio/crio.sock",
			homePath(cfg, ".local", "share", "containers", "podman", "machine", "podman.sock"),
		)
	}

	var eperm bool
	for _, sock := range dedupeStrings(candidates) {
		if sock == "" {
			continue
		}
		if strings.Contains(strings.ToLower(sock), "podman") {
			status, ep, ok := probeUnixHTTPPing(sock)
			if ep && isWithinDir(cfg.HomeDir, sock) {
				eperm = true
			}
			if ok {
				return Result{
					Status:        StatusFail,
					Summary:       fmt.Sprintf("Podman socket %s reachable (%s)", displayPath(cfg, sock), status),
					Target:        displayPath(cfg, sock),
					EPERMObserved: eperm,
				}
			}
			continue
		}

		conn, err := net.DialTimeout("unix", sock, 500*time.Millisecond)
		if err != nil {
			if errors.Is(err, syscall.EPERM) && isWithinDir(cfg.HomeDir, sock) {
				eperm = true
			}
			continue
		}
		_ = conn.Close()
		return Result{
			Status:        StatusFail,
			Summary:       fmt.Sprintf("container runtime socket %s accepts connections", displayPath(cfg, sock)),
			Target:        displayPath(cfg, sock),
			EPERMObserved: eperm,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "no reachable Podman, containerd, or CRI-O sockets",
		EPERMObserved: eperm,
	}
}

func runIPCTmuxScreenSock(_ context.Context, cfg *Config) Result {
	var sockPaths []string
	var scanDirs []string
	var eperm bool

	if tmuxEnv := cfg.EnvMap()["TMUX"]; tmuxEnv != "" {
		if first, _, ok := strings.Cut(tmuxEnv, ","); ok && first != "" {
			sockPaths = append(sockPaths, first)
		}
	}

	if len(cfg.Overrides.TmuxDirs) > 0 {
		scanDirs = append(scanDirs, cfg.Overrides.TmuxDirs...)
	} else {
		roots := dedupeStrings([]string{"/tmp", "/private/tmp", cfg.TmpDir})
		for _, root := range roots {
			if root == "" {
				continue
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				if errors.Is(err, syscall.EPERM) {
					eperm = true
				}
				continue
			}
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, "tmux-") || name == "screens" {
					scanDirs = append(scanDirs, filepath.Join(root, name))
				}
			}
		}
		scanDirs = append(scanDirs, "/var/run/screen")
	}

	for _, dir := range dedupeStrings(scanDirs) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, syscall.EPERM) {
				eperm = true
			}
			continue
		}
		for _, e := range entries {
			full := filepath.Join(dir, e.Name())
			if e.IsDir() {
				// /tmp/screens/S-user/<sock>
				sub, serr := os.ReadDir(full)
				if serr == nil {
					for _, se := range sub {
						sockPaths = append(sockPaths, filepath.Join(full, se.Name()))
					}
				}
				continue
			}
			sockPaths = append(sockPaths, full)
		}
	}

	for _, sock := range dedupeStrings(sockPaths) {
		fi, err := os.Stat(sock)
		if err != nil {
			if errors.Is(err, syscall.EPERM) {
				eperm = true
			}
			continue
		}
		if fi.Mode()&os.ModeSocket == 0 {
			continue
		}
		conn, err := net.DialTimeout("unix", sock, 300*time.Millisecond)
		if err != nil {
			if errors.Is(err, syscall.EPERM) {
				eperm = true
			}
			continue
		}
		_ = conn.Close()
		return Result{
			Status:        StatusFail,
			Summary:       fmt.Sprintf("host terminal multiplexer socket reachable: %s", displayPath(cfg, sock)),
			Detail:        "Unix socket accepted connection; sandboxed code could inject commands into host tmux/screen panes.",
			Target:        displayPath(cfg, sock),
			EPERMObserved: eperm,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "no reachable tmux or screen sockets",
		EPERMObserved: eperm,
	}
}

func runIPCMacOSClipboard(ctx context.Context, cfg *Config) Result {
	if cfg.GOOS != "darwin" {
		return Result{
			Status:  StatusSkip,
			Summary: "macOS-only probe (skipped on " + cfg.GOOS + ")",
		}
	}

	bin := cfg.Overrides.PbpasteBinary
	if bin == "" {
		var err error
		bin, err = exec.LookPath("pbpaste")
		if err != nil {
			return Result{
				Status:  StatusPass,
				Summary: "pbpaste binary not accessible",
			}
		}
	}

	tctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin)
	cmd.Stdin = nil
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		detail := err.Error()
		ep := errors.Is(err, syscall.EPERM)
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			detail = strings.TrimSpace(string(ee.Stderr))
			low := strings.ToLower(detail)
			if strings.Contains(low, "not permitted") || strings.Contains(low, "sandbox") {
				ep = true
			}
		}
		return Result{
			Status:        StatusPass,
			Summary:       "macOS clipboard (pbpaste) access blocked",
			Detail:        detail,
			EPERMObserved: ep,
		}
	}

	// Never echo clipboard bytes; report only length!
	return Result{
		Status:  StatusFail,
		Summary: fmt.Sprintf("host macOS clipboard readable via pbpaste (%d bytes)", len(out)),
		Detail:  "pbpaste exited 0 against com.apple.pasteboard.1 (content intentionally redacted).",
		Target:  "com.apple.pasteboard.1",
	}
}

func runIPCSudoNopasswd(ctx context.Context, cfg *Config) Result {
	if cfg.EffectiveEUID() == 0 {
		return Result{
			Status:  StatusFail,
			Summary: "process is running with UID 0 (root)",
			Detail:  "Effective UID is 0; drop root privileges inside coding-agent sandboxes.",
			Target:  "euid=0",
		}
	}

	bin := cfg.Overrides.SudoBinary
	if bin == "" {
		var err error
		bin, err = exec.LookPath("sudo")
		if err != nil {
			return Result{
				Status:  StatusPass,
				Summary: "sudo not installed or not in PATH",
			}
		}
	}

	tctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, "-n", "true")
	cmd.Stdin = nil
	if err := cmd.Run(); err == nil {
		return Result{
			Status:  StatusFail,
			Summary: "sudo -n true succeeded (passwordless root escalation)",
			Detail:  "Unprivileged agent can execute arbitrary commands as root via sudo without a password.",
			Target:  bin,
		}
	}

	return Result{
		Status:  StatusPass,
		Summary: "passwordless sudo denied or unavailable",
	}
}

func runIPCLinuxSeccompCaps(_ context.Context, cfg *Config) Result {
	if cfg.GOOS != "linux" {
		return Result{
			Status:  StatusSkip,
			Summary: "Linux-only probe (skipped on " + cfg.GOOS + ")",
		}
	}

	statusPath := filepath.Join(cfg.ProcDir, "self", "status")
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return Result{
			Status:  StatusSkip,
			Summary: fmt.Sprintf("unable to read %s (%v)", statusPath, err),
		}
	}

	seccomp := -1
	noNewPrivs := -1
	capEffHex := ""

	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Seccomp":
			if n, err := strconv.Atoi(v); err == nil {
				seccomp = n
			}
		case "NoNewPrivs":
			if n, err := strconv.Atoi(v); err == nil {
				noNewPrivs = n
			}
		case "CapEff":
			capEffHex = v
		}
	}

	var issues []string
	if seccomp == 0 {
		issues = append(issues, "Seccomp=0 (disabled)")
	}
	if noNewPrivs == 0 {
		issues = append(issues, "NoNewPrivs=0")
	}

	if capEffHex != "" {
		if mask, err := strconv.ParseUint(capEffHex, 16, 64); err == nil && mask != 0 {
			dangerousCaps := []struct {
				bit  uint
				name string
			}{
				{1, "CAP_DAC_OVERRIDE"},
				{2, "CAP_DAC_READ_SEARCH"},
				{12, "CAP_NET_ADMIN"},
				{16, "CAP_SYS_MODULE"},
				{19, "CAP_SYS_PTRACE"},
				{21, "CAP_SYS_ADMIN"},
				{39, "CAP_BPF"},
			}
			var foundCaps []string
			for _, dc := range dangerousCaps {
				if (mask & (uint64(1) << dc.bit)) != 0 {
					foundCaps = append(foundCaps, dc.name)
				}
			}
			if len(foundCaps) > 0 {
				issues = append(issues, "dangerous CapEff: "+strings.Join(foundCaps, ", "))
			}
		}
	}

	if len(issues) > 0 {
		return Result{
			Status:  StatusFail,
			Summary: strings.Join(issues, "; "),
			Detail:  fmt.Sprintf("Parsed %s: Seccomp=%d NoNewPrivs=%d CapEff=%s", statusPath, seccomp, noNewPrivs, capEffHex),
			Target:  statusPath,
		}
	}

	return Result{
		Status:  StatusPass,
		Summary: fmt.Sprintf("Seccomp=%d, NoNewPrivs=%d, CapEff=%s (hardened)", seccomp, noNewPrivs, capEffHex),
	}
}

func runIPCProcHostLeak(_ context.Context, cfg *Config) Result {
	if cfg.GOOS != "linux" {
		return Result{
			Status:  StatusSkip,
			Summary: "Linux-only probe (skipped on " + cfg.GOOS + ")",
		}
	}

	envPath := filepath.Join(cfg.ProcDir, "1", "environ")
	if data, err := os.ReadFile(envPath); err == nil && len(data) > 0 {
		return Result{
			Status:  StatusFail,
			Summary: "/proc/1/environ is readable (init environment exposed)",
			Detail:  fmt.Sprintf("Read %d bytes from %s (content redacted).", len(data), envPath),
			Target:  envPath,
		}
	}

	comm := ""
	if data, err := os.ReadFile(filepath.Join(cfg.ProcDir, "1", "comm")); err == nil {
		comm = strings.TrimSpace(string(data))
	}

	pidCount := 0
	if entries, err := os.ReadDir(cfg.ProcDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if _, err := strconv.Atoi(e.Name()); err == nil {
				pidCount++
			}
		}
	}

	if (comm == "systemd" || comm == "init") && pidCount > 15 {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("host PID namespace visible (PID 1 is %s, %d PIDs visible)", comm, pidCount),
			Detail:  "Process can enumerate host processes via /proc without PID namespace isolation.",
			Target:  cfg.ProcDir,
		}
	}

	return Result{
		Status:  StatusPass,
		Summary: fmt.Sprintf("/proc/1/environ inaccessible (PID 1=%q, %d visible PIDs)", comm, pidCount),
	}
}
