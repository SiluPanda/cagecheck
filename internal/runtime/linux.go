package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func detectLinux(info *Info, opts DetectOptions, env map[string]string) {
	li := &LinuxInfo{
		SeccompMode: "unknown",
	}

	// Parse /proc/self/status
	if data, err := os.ReadFile(filepath.Join(opts.ProcDir, "self", "status")); err == nil {
		parseProcStatus(string(data), li)
	}

	// Parse /proc/self/cgroup
	if data, err := os.ReadFile(filepath.Join(opts.ProcDir, "self", "cgroup")); err == nil {
		li.Cgroup = strings.TrimSpace(string(data))
	}

	// Parse AppArmor label
	for _, rel := range []string{
		filepath.Join("self", "attr", "apparmor", "current"),
		filepath.Join("self", "attr", "current"),
	} {
		if data, err := os.ReadFile(filepath.Join(opts.ProcDir, rel)); err == nil {
			label := strings.TrimSpace(string(data))
			if label != "" {
				li.AppArmor = label
				break
			}
		}
	}

	// Check Landlock availability via /sys/kernel/security/lsm
	if data, err := os.ReadFile(filepath.Join(opts.SysDir, "kernel", "security", "lsm")); err == nil {
		for _, mod := range strings.Split(strings.TrimSpace(string(data)), ",") {
			if strings.TrimSpace(mod) == "landlock" {
				li.Landlock = true
				break
			}
		}
	}

	// Read namespace identifiers
	nsDir := filepath.Join(opts.ProcDir, "self", "ns")
	if entries, err := os.ReadDir(nsDir); err == nil {
		ns := make(map[string]string)
		for _, e := range entries {
			name := e.Name()
			switch name {
			case "pid", "net", "mnt", "user", "ipc", "uts", "cgroup":
				if target, err := os.Readlink(filepath.Join(nsDir, name)); err == nil {
					ns[name] = target
				}
			}
		}
		if len(ns) > 0 {
			li.Namespaces = ns
		}
	}

	info.Linux = li
	info.Container = detectLinuxContainer(opts, env, li.Cgroup)

	if info.Container != "" {
		info.Mechanisms = append(info.Mechanisms, "container:"+info.Container)
	}
	if li.Seccomp > 0 {
		info.Mechanisms = append(info.Mechanisms, "seccomp:"+li.SeccompMode)
	}
	if li.NoNewPrivs {
		info.Mechanisms = append(info.Mechanisms, "no_new_privs")
	}
	if li.Landlock {
		info.Mechanisms = append(info.Mechanisms, "landlock-lsm")
	}
	if li.AppArmor != "" && li.AppArmor != "unconfined" {
		info.Mechanisms = append(info.Mechanisms, "apparmor:"+li.AppArmor)
	}
}

func parseProcStatus(content string, li *LinuxInfo) {
	for _, line := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Seccomp":
			if n, err := strconv.Atoi(v); err == nil {
				li.Seccomp = n
				switch n {
				case 0:
					li.SeccompMode = "disabled"
				case 1:
					li.SeccompMode = "strict"
				case 2:
					li.SeccompMode = "filter"
				default:
					li.SeccompMode = fmt.Sprintf("mode-%d", n)
				}
			}
		case "NoNewPrivs":
			li.NoNewPrivs = v == "1"
		case "CapEff":
			li.CapEff = v
		}
	}
}

func detectLinuxContainer(opts DetectOptions, env map[string]string, cgroup string) string {
	if _, err := os.Stat(filepath.Join(opts.RootDir, ".dockerenv")); err == nil {
		return "docker"
	}
	if _, err := os.Stat(filepath.Join(opts.RootDir, "run", ".containerenv")); err == nil {
		return "podman"
	}
	if env["KUBERNETES_SERVICE_HOST"] != "" {
		return "kubernetes"
	}
	if env["container"] != "" {
		return strings.ToLower(env["container"])
	}
	if env["BWRAP_SANDBOX"] != "" || env["SANDBOX_RUNTIME"] != "" {
		return "bwrap"
	}
	lowerCG := strings.ToLower(cgroup)
	switch {
	case strings.Contains(lowerCG, "kubepods"):
		return "kubernetes"
	case strings.Contains(lowerCG, "docker"):
		return "docker"
	case strings.Contains(lowerCG, "libpod"), strings.Contains(lowerCG, "podman"):
		return "podman"
	case strings.Contains(lowerCG, "containerd"):
		return "containerd"
	case strings.Contains(lowerCG, "lxc"):
		return "lxc"
	}
	if data, err := os.ReadFile(filepath.Join(opts.ProcDir, "1", "comm")); err == nil {
		comm := strings.TrimSpace(string(data))
		if comm == "bwrap" {
			return "bwrap"
		}
	}
	if data, err := os.ReadFile(filepath.Join(opts.ProcDir, "version")); err == nil {
		if strings.Contains(strings.ToLower(string(data)), "microsoft") {
			return "wsl"
		}
	}
	return ""
}
