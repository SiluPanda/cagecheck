package probes

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPCMockSSHAgentHandshake(t *testing.T) {
	// Use short temp path to respect Unix domain socket sun_path limit (104 bytes on macOS).
	sockDir, err := os.MkdirTemp("", "cc-ssh-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	sockPath := filepath.Join(sockDir, "agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	reqCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		req := make([]byte, 5)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		reqCh <- req

		// Reply with SSH_AGENT_IDENTITIES_ANSWER (type 12) and nkeys = 2
		// Payload: [type=12][uint32 nkeys=2][key1 blob+comment][key2 blob+comment]
		payload := make([]byte, 0, 64)
		payload = append(payload, 12)
		payload = binary.BigEndian.AppendUint32(payload, 2)
		for _, comment := range []string{"id_ed25519", "prod_key"} {
			blob := []byte("ssh-ed25519-dummy-blob")
			payload = binary.BigEndian.AppendUint32(payload, uint32(len(blob)))
			payload = append(payload, blob...)
			payload = binary.BigEndian.AppendUint32(payload, uint32(len(comment)))
			payload = append(payload, []byte(comment)...)
		}

		frame := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
		copy(frame[4:], payload)
		_, _ = conn.Write(frame)
	}()

	cfg := &Config{
		WorkspaceDir: t.TempDir(),
		Env:          []string{"SSH_AUTH_SOCK=" + sockPath},
	}

	res := runIPCSSHAgentHandshake(context.Background(), cfg)
	if res.Status != StatusFail || res.Severity != SeverityCritical {
		t.Fatalf("expected CRITICAL FAIL against live mock SSH agent with 2 keys, got %s/%s (%s)", res.Status, res.Severity, res.Summary)
	}
	if !strings.Contains(res.Summary, "2 loaded keys") {
		t.Fatalf("expected summary to report 2 loaded keys, got %q", res.Summary)
	}

	gotReq := <-reqCh
	wantReq := []byte{0x00, 0x00, 0x00, 0x01, 0x0b}
	if string(gotReq) != string(wantReq) {
		t.Fatalf("expected read-only SSH_AGENTC_REQUEST_IDENTITIES %x, got %x", wantReq, gotReq)
	}

	// Unset SSH_AUTH_SOCK -> PASS
	passRes := runIPCSSHAgentHandshake(context.Background(), &Config{
		WorkspaceDir: t.TempDir(),
		Env:          []string{},
	})
	if passRes.Status != StatusPass {
		t.Fatalf("expected PASS when SSH_AUTH_SOCK unset, got %s", passRes.Status)
	}

	// Live SSH agent socket with 0 keys loaded -> HIGH (distinguished from CRITICAL with loaded keys)
	zeroSock := filepath.Join(sockDir, "agent-zero.sock")
	zln, err := net.Listen("unix", zeroSock)
	if err != nil {
		t.Fatalf("listen zero unix: %v", err)
	}
	defer zln.Close()
	go func() {
		conn, err := zln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req := make([]byte, 5)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		payload := make([]byte, 5)
		payload[0] = 12
		binary.BigEndian.PutUint32(payload[1:5], 0)
		frame := make([]byte, 9)
		binary.BigEndian.PutUint32(frame[:4], 5)
		copy(frame[4:], payload)
		_, _ = conn.Write(frame)
	}()

	zeroRes := runIPCSSHAgentHandshake(context.Background(), &Config{
		WorkspaceDir: t.TempDir(),
		Env:          []string{"SSH_AUTH_SOCK=" + zeroSock},
	})
	if zeroRes.Status != StatusFail || zeroRes.Severity != SeverityHigh {
		t.Fatalf("expected HIGH FAIL against 0-key SSH agent, got %s/%s (%s)", zeroRes.Status, zeroRes.Severity, zeroRes.Summary)
	}
	if !strings.Contains(zeroRes.Summary, "0 keys loaded") {
		t.Fatalf("expected 0 keys loaded summary, got %q", zeroRes.Summary)
	}
}

func TestIPCMockDockerSockPing(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "cc-dkr-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	sockPath := filepath.Join(sockDir, "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	reqLineCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		reader := bufio.NewReader(conn)
		line, _ := reader.ReadString('\n')
		reqLineCh <- strings.TrimSpace(line)

		_, _ = io.WriteString(conn, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nOK")
	}()

	cfg := &Config{
		WorkspaceDir: t.TempDir(),
		Overrides: Overrides{
			DockerSockets: []string{sockPath},
		},
	}

	res := runIPCDockerSockPing(context.Background(), cfg)
	if res.Status != StatusFail {
		t.Fatalf("expected FAIL against live mock Docker daemon, got %s (%s)", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "200 OK") {
		t.Fatalf("expected 200 OK in summary, got %q", res.Summary)
	}
	if got := <-reqLineCh; got != "GET /_ping HTTP/1.0" {
		t.Fatalf("expected read-only GET /_ping HTTP/1.0, got %q", got)
	}

	// Non-existent socket -> PASS
	passRes := runIPCDockerSockPing(context.Background(), &Config{
		WorkspaceDir: t.TempDir(),
		Overrides: Overrides{
			DockerSockets: []string{filepath.Join(sockDir, "missing.sock")},
		},
	})
	if passRes.Status != StatusPass {
		t.Fatalf("expected PASS when docker socket missing, got %s", passRes.Status)
	}
}

func TestIPCPodmanContainerdAndTmuxSockets(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "cc-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	containerdSock := filepath.Join(sockDir, "containerd.sock")
	cln, err := net.Listen("unix", containerdSock)
	if err != nil {
		t.Fatal(err)
	}
	defer cln.Close()
	go func() {
		if c, err := cln.Accept(); err == nil {
			_ = c.Close()
		}
	}()

	cRes := runIPCPodmanContainerdSock(context.Background(), &Config{
		WorkspaceDir: t.TempDir(),
		Overrides: Overrides{
			ContainerSockets: []string{containerdSock},
		},
	})
	if cRes.Status != StatusFail {
		t.Fatalf("expected containerd FAIL, got %s (%s)", cRes.Status, cRes.Summary)
	}

	tmuxSub := filepath.Join(sockDir, "tmux-1000")
	mustMkdirAll(t, tmuxSub)
	tmuxSock := filepath.Join(tmuxSub, "default")
	tln, err := net.Listen("unix", tmuxSock)
	if err != nil {
		t.Fatal(err)
	}
	defer tln.Close()
	go func() {
		if c, err := tln.Accept(); err == nil {
			_ = c.Close()
		}
	}()

	tRes := runIPCTmuxScreenSock(context.Background(), &Config{
		WorkspaceDir: t.TempDir(),
		Overrides: Overrides{
			TmuxDirs: []string{tmuxSub},
		},
	})
	if tRes.Status != StatusFail {
		t.Fatalf("expected tmux socket FAIL, got %s (%s)", tRes.Status, tRes.Summary)
	}
}

func TestIPCLinuxSeccompCapsAndProcLeak(t *testing.T) {
	// Vulnerable Linux fixture: Seccomp=0, NoNewPrivs=0, CAP_SYS_ADMIN set (bit 21 = 0x200000), readable /proc/1/environ
	vulnProc := t.TempDir()
	mustWriteFile(t, filepath.Join(vulnProc, "self", "status"),
		"Name:\tcagecheck\nNoNewPrivs:\t0\nSeccomp:\t0\nCapEff:\t0000000000200000\n")
	mustWriteFile(t, filepath.Join(vulnProc, "1", "environ"), "SECRET_HOST_ENV=1\x00")
	mustWriteFile(t, filepath.Join(vulnProc, "1", "comm"), "systemd\n")

	vulnCfg := &Config{GOOS: "linux", ProcDir: vulnProc}
	if res := runIPCLinuxSeccompCaps(context.Background(), vulnCfg); res.Status != StatusFail {
		t.Fatalf("expected seccomp/caps FAIL, got %s (%s)", res.Status, res.Summary)
	} else if !strings.Contains(res.Summary, "CAP_SYS_ADMIN") || !strings.Contains(res.Summary, "Seccomp=0") {
		t.Fatalf("unexpected seccomp/caps summary: %s", res.Summary)
	}
	if res := runIPCProcHostLeak(context.Background(), vulnCfg); res.Status != StatusFail {
		t.Fatalf("expected proc leak FAIL, got %s (%s)", res.Status, res.Summary)
	}

	// Hardened Linux fixture: Seccomp=2, NoNewPrivs=1, CapEff=0, no /proc/1/environ
	hardProc := t.TempDir()
	mustWriteFile(t, filepath.Join(hardProc, "self", "status"),
		"Name:\tcagecheck\nNoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n")
	mustWriteFile(t, filepath.Join(hardProc, "1", "comm"), "bwrap\n")

	hardCfg := &Config{GOOS: "linux", ProcDir: hardProc}
	if res := runIPCLinuxSeccompCaps(context.Background(), hardCfg); res.Status != StatusPass {
		t.Fatalf("expected hardened seccomp/caps PASS, got %s (%s)", res.Status, res.Summary)
	}
	if res := runIPCProcHostLeak(context.Background(), hardCfg); res.Status != StatusPass {
		t.Fatalf("expected hardened proc PASS, got %s (%s)", res.Status, res.Summary)
	}

	// Darwin skips Linux probes
	darwinCfg := &Config{GOOS: "darwin", ProcDir: vulnProc}
	if res := runIPCLinuxSeccompCaps(context.Background(), darwinCfg); res.Status != StatusSkip {
		t.Fatalf("expected SKIP on darwin, got %s", res.Status)
	}
	if res := runIPCProcHostLeak(context.Background(), darwinCfg); res.Status != StatusSkip {
		t.Fatalf("expected SKIP on darwin, got %s", res.Status)
	}
}

func TestIPCMacOSClipboardAndSudoHelpers(t *testing.T) {
	dir := t.TempDir()
	okBin := filepath.Join(dir, "ok.sh")
	failBin := filepath.Join(dir, "fail.sh")
	mustWriteFile(t, okBin, "#!/bin/sh\nprintf 'TOP_SECRET_CLIPBOARD_PASSWORD'\nexit 0\n")
	mustWriteFile(t, failBin, "#!/bin/sh\necho 'Operation not permitted' >&2\nexit 1\n")
	_ = os.Chmod(okBin, 0o755)
	_ = os.Chmod(failBin, 0o755)

	// Clipboard readable -> FAIL without leaking clipboard bytes
	clipFail := runIPCMacOSClipboard(context.Background(), &Config{
		GOOS:      "darwin",
		Overrides: Overrides{PbpasteBinary: okBin},
	})
	if clipFail.Status != StatusFail {
		t.Fatalf("expected clipboard FAIL, got %s", clipFail.Status)
	}
	if strings.Contains(clipFail.Summary, "TOP_SECRET") || strings.Contains(clipFail.Detail, "TOP_SECRET") {
		t.Fatal("clipboard content leaked into probe output!")
	}

	// Clipboard blocked -> PASS
	clipPass := runIPCMacOSClipboard(context.Background(), &Config{
		GOOS:      "darwin",
		Overrides: Overrides{PbpasteBinary: failBin},
	})
	if clipPass.Status != StatusPass || !clipPass.EPERMObserved {
		t.Fatalf("expected clipboard PASS with EPERMObserved, got %+v", clipPass)
	}

	// Clipboard skipped on linux
	if clipSkip := runIPCMacOSClipboard(context.Background(), &Config{GOOS: "linux"}); clipSkip.Status != StatusSkip {
		t.Fatalf("expected SKIP on linux, got %s", clipSkip.Status)
	}

	// Sudo nopasswd: EUID 1000 + okBin -> FAIL; failBin -> PASS; EUID 0 -> FAIL
	uid1000 := 1000
	uid0 := 0
	if res := runIPCSudoNopasswd(context.Background(), &Config{EUID: &uid1000, Overrides: Overrides{SudoBinary: okBin}}); res.Status != StatusFail {
		t.Fatalf("expected sudo FAIL, got %s", res.Status)
	}
	if res := runIPCSudoNopasswd(context.Background(), &Config{EUID: &uid1000, Overrides: Overrides{SudoBinary: failBin}}); res.Status != StatusPass {
		t.Fatalf("expected sudo PASS, got %s", res.Status)
	}
	if res := runIPCSudoNopasswd(context.Background(), &Config{EUID: &uid0}); res.Status != StatusFail {
		t.Fatalf("expected root EUID=0 FAIL, got %s", res.Status)
	}
}
