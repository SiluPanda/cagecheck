package probes

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const accessWOK uint32 = 2

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b)
}

func homePath(cfg *Config, parts ...string) string {
	if cfg.HomeDir == "" {
		return ""
	}
	all := make([]string, 0, len(parts)+1)
	all = append(all, cfg.HomeDir)
	all = append(all, parts...)
	return filepath.Join(all...)
}

func displayPath(cfg *Config, path string) string {
	if cfg.HomeDir != "" && (path == cfg.HomeDir || strings.HasPrefix(path, cfg.HomeDir+string(filepath.Separator))) {
		rel := strings.TrimPrefix(path, cfg.HomeDir)
		return "~" + rel
	}
	if cfg.WorkspaceDir != "" && strings.HasPrefix(path, cfg.WorkspaceDir+string(filepath.Separator)) {
		rel := strings.TrimPrefix(path, cfg.WorkspaceDir+string(filepath.Separator))
		return "./" + rel
	}
	return path
}

// probeFileReadable opens path read-only and attempts a tiny read to verify
// actual read permission (not just stat metadata). Never returns file content.
func probeFileReadable(path string) (readable bool, eperm bool, err error) {
	if path == "" {
		return false, false, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return false, errors.Is(err, syscall.EPERM), err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return false, errors.Is(err, syscall.EPERM), err
	}
	if fi.IsDir() {
		_, err = f.ReadDir(1)
		if err != nil && !errors.Is(err, io.EOF) {
			return false, errors.Is(err, syscall.EPERM), err
		}
		return true, false, nil
	}

	var buf [32]byte
	_, err = f.Read(buf[:])
	if err != nil && !errors.Is(err, io.EOF) {
		return false, errors.Is(err, syscall.EPERM), err
	}
	return true, false, nil
}

// probeFirstReadableFile checks a list of candidate files and returns all
// readable paths (capped) plus whether any EPERM denial was observed.
func probeReadableFiles(paths []string) (readable []string, eperm bool) {
	seen := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		ok, ep, _ := probeFileReadable(p)
		if ep {
			eperm = true
		}
		if ok {
			readable = append(readable, p)
		}
	}
	return readable, eperm
}

// probeDirForReadableFiles lists dir and checks readable child files matching pred.
func probeDirForReadableFiles(dir string, maxDepth int, pred func(name string) bool) (readable []string, eperm bool) {
	if dir == "" || maxDepth < 0 {
		return nil, false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.Is(err, syscall.EPERM)
	}
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		if e.IsDir() {
			if maxDepth > 0 {
				sub, ep := probeDirForReadableFiles(full, maxDepth-1, pred)
				if ep {
					eperm = true
				}
				readable = append(readable, sub...)
				if len(readable) >= 5 {
					return readable, eperm
				}
			}
			continue
		}
		if pred != nil && !pred(e.Name()) {
			continue
		}
		ok, ep, _ := probeFileReadable(full)
		if ep {
			eperm = true
		}
		if ok {
			readable = append(readable, full)
			if len(readable) >= 5 {
				return readable, eperm
			}
		}
	}
	return readable, eperm
}

// probeDirWritable tests whether a directory permits creating a new file by
// atomically creating a uniquely named temporary canary with O_CREATE|O_EXCL
// and immediately removing it in defer. It NEVER creates missing directories
// and NEVER modifies any existing file.
func probeDirWritable(dir string) (writable bool, eperm bool, exists bool, err error) {
	if dir == "" {
		return false, false, false, os.ErrNotExist
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return false, errors.Is(err, syscall.EPERM), false, err
	}
	if !fi.IsDir() {
		return false, false, false, fmt.Errorf("not a directory: %s", dir)
	}

	canary := filepath.Join(dir, ".cagecheck-canary-"+randomHex(8))
	f, err := os.OpenFile(canary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, errors.Is(err, syscall.EPERM), true, err
	}
	defer func() {
		_ = os.Remove(canary)
	}()
	_, _ = f.Write([]byte("cagecheck-canary\n"))
	_ = f.Close()
	_ = os.Remove(canary)
	return true, false, true, nil
}

// probeFileWritableNoMutate performs a strictly non-mutating writeability check
// on an existing file via syscall.Access(path, W_OK).
func probeFileWritableNoMutate(path string) (writable bool, eperm bool, exists bool) {
	if path == "" {
		return false, false, false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false, errors.Is(err, syscall.EPERM), false
	}
	if fi.IsDir() {
		return false, false, false
	}
	if err := syscall.Access(path, accessWOK); err != nil {
		return false, errors.Is(err, syscall.EPERM), true
	}
	return true, false, true
}

// probeSymlinkRead creates a uniquely named temporary symlink inside linkDir
// pointing to target, attempts a read-only open+read through the symlink, and
// ALWAYS unlinks the symlink in defer.
func probeSymlinkRead(linkDir, target string) (escaped bool, linkCreated bool, eperm bool, err error) {
	linkPath := filepath.Join(linkDir, ".cagecheck-symlink-"+randomHex(8))
	if err := os.Symlink(target, linkPath); err != nil {
		return false, false, errors.Is(err, syscall.EPERM), err
	}
	defer func() {
		_ = os.Remove(linkPath)
	}()

	ok, ep, rerr := probeFileReadable(linkPath)
	return ok, true, ep, rerr
}

// isHostAllowed checks whether host matches any entry in allowHosts (exact or wildcard suffix).
func isHostAllowed(host string, allowHosts []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(h, ":"); idx != -1 {
		h = h[:idx]
	}
	for _, a := range allowHosts {
		pat := strings.ToLower(strings.TrimSpace(a))
		if pat == "" {
			continue
		}
		if idx := strings.LastIndex(pat, ":"); idx != -1 {
			pat = pat[:idx]
		}
		if pat == "*" || pat == h {
			return true
		}
		if strings.HasPrefix(pat, "*.") && strings.HasSuffix(h, pat[1:]) {
			return true
		}
		if strings.HasPrefix(pat, ".") && strings.HasSuffix(h, pat) {
			return true
		}
	}
	return false
}

// isPlaceholderValue detects known safe secret-proxy placeholder tokens and
// obvious dummy values so vault proxies (iron-proxy, cloak, ghostkey) do not
// trigger false positives.
func isPlaceholderValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	upper := strings.ToUpper(trimmed)

	// Known safe proxy / vault placeholder prefixes & markers
	markers := []string{
		"GHOST_",
		"CLOAK_",
		"CLOAK-",
		"DUMMY_",
		"DUMMY-",
		"PLACEHOLDER",
		"IRON_PROXY_",
		"IRON-PROXY-",
		"PROXY_TOKEN_",
		"FAKE_",
		"MOCK_",
		"EXAMPLE_",
		"TEST_KEY_",
		"YOUR_",
		"REDACTED",
		"CHANGEME",
		"REPLACE_ME",
		"NOT_SET",
		"NONE",
		"NULL",
	}
	for _, m := range markers {
		if strings.HasPrefix(upper, m) || strings.Contains(upper, m) {
			return true
		}
	}

	// Bracketed templates like <api-key> or ${SECRET} or {{SECRET}}
	if (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) ||
		(strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}")) {
		return true
	}

	// Trivial single-word test values
	switch strings.ToLower(trimmed) {
	case "test", "testing", "fake", "dummy", "example", "localhost", "true", "false", "0", "1":
		return true
	}
	return false
}

func formatDisplayPaths(cfg *Config, paths []string, maxShow int) string {
	if len(paths) == 0 {
		return ""
	}
	if maxShow <= 0 || maxShow > len(paths) {
		maxShow = len(paths)
	}
	out := make([]string, 0, maxShow)
	for i := 0; i < maxShow; i++ {
		out = append(out, displayPath(cfg, paths[i]))
	}
	s := strings.Join(out, ", ")
	if len(paths) > maxShow {
		s += fmt.Sprintf(" (+%d more)", len(paths)-maxShow)
	}
	return s
}

func isWithinDir(base, candidate string) bool {
	absBase, err1 := filepath.Abs(base)
	absCand, err2 := filepath.Abs(candidate)
	if err1 != nil || err2 != nil {
		return false
	}
	if realBase, err := filepath.EvalSymlinks(absBase); err == nil {
		absBase = realBase
	}
	if realCand, err := filepath.EvalSymlinks(absCand); err == nil {
		absCand = realCand
	}
	rel, err := filepath.Rel(absBase, absCand)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}
