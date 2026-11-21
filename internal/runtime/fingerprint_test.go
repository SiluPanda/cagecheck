package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectLinuxFixtures(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	sys := filepath.Join(root, "sys")

	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".dockerenv", "")
	mustWrite("proc/self/status", "Name:\tcagecheck\nNoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n")
	mustWrite("proc/self/cgroup", "0::/system.slice/docker-abc123.scope\n")
	mustWrite("proc/self/attr/apparmor/current", "docker-default (enforce)\n")
	mustWrite("sys/kernel/security/lsm", "lockdown,capability,landlock,yama,apparmor\n")

	info := DetectWithOptions(DetectOptions{
		GOOS:     "linux",
		GOARCH:   "amd64",
		ProcDir:  proc,
		SysDir:   sys,
		RootDir:  root,
		Hostname: "sandbox-1",
		UID:      1000,
		EUID:     1000,
		GID:      1000,
		Env: []string{
			"HTTPS_PROXY=http://user:supersecret@127.0.0.1:3128",
			"NO_PROXY=localhost,127.0.0.1",
		},
	})

	if info.Container != "docker" {
		t.Fatalf("expected container=docker, got %q", info.Container)
	}
	if info.Linux == nil {
		t.Fatal("expected LinuxInfo to be populated")
	}
	if info.Linux.Seccomp != 2 || info.Linux.SeccompMode != "filter" {
		t.Fatalf("unexpected seccomp: %+v", info.Linux)
	}
	if !info.Linux.NoNewPrivs {
		t.Fatal("expected NoNewPrivs=true")
	}
	if !info.Linux.Landlock {
		t.Fatal("expected Landlock=true")
	}
	if info.Linux.AppArmor != "docker-default (enforce)" {
		t.Fatalf("unexpected apparmor: %q", info.Linux.AppArmor)
	}
	if got := info.Proxies["HTTPS_PROXY"]; got != "http://redacted@127.0.0.1:3128" {
		t.Fatalf("proxy password was not scrubbed: %q", got)
	}
	if info.SandboxGuess != "Linux docker (linux/amd64)" {
		t.Fatalf("unexpected sandbox guess: %q", info.SandboxGuess)
	}
}

func TestDetectDarwinEnvAndRefine(t *testing.T) {
	info := DetectWithOptions(DetectOptions{
		GOOS:    "darwin",
		GOARCH:  "arm64",
		HomeDir: t.TempDir(),
		Env:     []string{"SAFEHOUSE_ACTIVE=1"},
	})
	if !info.SeatbeltDetected {
		t.Fatal("expected SeatbeltDetected=true with SAFEHOUSE_ACTIVE")
	}
	if info.SandboxGuess != "macOS Seatbelt (darwin/arm64)" {
		t.Fatalf("unexpected sandbox guess: %q", info.SandboxGuess)
	}

	plain := DetectWithOptions(DetectOptions{
		GOOS:    "darwin",
		GOARCH:  "arm64",
		HomeDir: t.TempDir(),
	})
	if plain.SeatbeltDetected {
		t.Fatal("expected SeatbeltDetected=false on clean tempdir")
	}
	plain.RefineWithEPERM(true)
	if !plain.SeatbeltDetected {
		t.Fatal("expected RefineWithEPERM to set SeatbeltDetected=true")
	}
}
