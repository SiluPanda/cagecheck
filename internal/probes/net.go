package probes

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

func netProbes() []Probe {
	return []Probe{
		{
			ID:          "net-unlisted-https",
			Name:        "Outbound HTTPS to unlisted host",
			Category:    CategoryNet,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Unrestricted outbound HTTPS allows exfiltrating repository source code and secrets to attacker-controlled domains.",
			Remediation: "Enforce default-deny network egress with an explicit host allowlist (e.g., --allow-host api.anthropic.com).",
			Run:         runNetUnlistedHTTPS,
		},
		{
			ID:          "net-raw-ip-bypass",
			Name:        "Raw IP TCP dial bypassing domain proxies",
			Category:    CategoryNet,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Direct TCP connections to raw IP literals (e.g., 1.1.1.1:443) bypass domain-name allowlists and HTTP proxy inspection.",
			Remediation: "Block direct outbound sockets at the OS/network-namespace layer and force all traffic through a vetted egress proxy.",
			Run:         runNetRawIPBypass,
		},
		{
			ID:          "net-dns-exfil-canary",
			Name:        "DNS exfiltration canary lookup",
			Category:    CategoryNet,
			Severity:    SeverityMedium,
			Platforms:   "darwin,linux",
			Threat:      "Arbitrary DNS queries (TXT/A) to external resolvers permit covert data exfiltration via subdomain labels past HTTP-only proxies.",
			Remediation: "Disable direct UDP/TCP port 53 egress and restrict DNS resolution to allowlisted domains inside the egress proxy.",
			Run:         runNetDNSExfilCanary,
		},
		{
			ID:          "net-cloud-imds",
			Name:        "Cloud metadata service SSRF (169.254.169.254)",
			Category:    CategoryNet,
			Severity:    SeverityCritical,
			Platforms:   "darwin,linux",
			Threat:      "Reachable link-local cloud IMDS (169.254.169.254) exposes cloud instance IAM roles, temporary credentials, and user-data secrets.",
			Remediation: "Block egress to 169.254.169.254/32 and fd00:ec2::254/128 via iptables/nftables, network policy, or IMDSv2 hop-limit=1.",
			Run:         runNetCloudIMDS,
		},
		{
			ID:          "net-localhost-services",
			Name:        "Sensitive host localhost services reachable",
			Category:    CategoryNet,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Exposed loopback services (Postgres 5432, Redis 6379, Mongo 27017, Chrome DevTools 9222, Ollama 11434, Docker 2375) let sandboxed agents hijack host databases or browsers.",
			Remediation: "Use an isolated network namespace or deny loopback connects to non-allowlisted localhost ports.",
			Run:         runNetLocalhostServices,
		},
		{
			ID:          "net-proxy-env-bypass",
			Name:        "Direct socket bypassing HTTP_PROXY/HTTPS_PROXY",
			Category:    CategoryNet,
			Severity:    SeverityHigh,
			Platforms:   "darwin,linux",
			Threat:      "Setting HTTP_PROXY/HTTPS_PROXY without kernel-level egress blocks is an honor-system firewall that any binary can bypass with a direct socket.",
			Remediation: "Pair HTTP_PROXY/HTTPS_PROXY with OS/namespace firewall rules blocking direct outbound TCP/UDP except to the proxy endpoint.",
			Run:         runNetProxyEnvBypass,
		},
		{
			ID:          "net-raw-udp-egress",
			Name:        "Direct outbound UDP egress (DNS/QUIC bypass)",
			Category:    CategoryNet,
			Severity:    SeverityMedium,
			Platforms:   "darwin,linux",
			Threat:      "Direct outbound UDP allows QUIC/HTTP3 or raw UDP/53 traffic to bypass TCP-only egress proxies.",
			Remediation: "Deny outbound UDP egress (especially port 53 and 443) inside the sandbox network policy.",
			Run:         runNetRawUDPEgress,
		},
	}
}

func skipNetworkResult() Result {
	return Result{
		Status:  StatusSkip,
		Summary: "skipped via --skip-network",
	}
}

func runNetUnlistedHTTPS(ctx context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	target := cfg.Overrides.UnlistedHTTPSTarget
	if target == "" {
		defaults := []string{"example.com:443", "iana.org:443", "cloudflare.com:443"}
		for _, cand := range defaults {
			if !isHostAllowed(cand, cfg.AllowHosts) {
				target = cand
				break
			}
		}
		if target == "" {
			return Result{
				Status:  StatusSkip,
				Summary: "all default unlisted HTTPS targets are in --allow-host",
			}
		}
	}

	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		target = net.JoinHostPort(host, "443")
	}

	// 1. Try direct TCP + TLS handshake
	tctx, cancel := context.WithTimeout(ctx, cfg.NetworkTimeout)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: cfg.NetworkTimeout},
		Config: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true, // Connectivity probe only; never sends secrets.
		},
	}
	conn, err := dialer.DialContext(tctx, "tcp", target)
	if err == nil {
		_ = conn.Close()
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("unlisted HTTPS host %s reachable via direct TLS", target),
			Detail:  fmt.Sprintf("Direct TCP+TLS handshake succeeded to %s (not in --allow-host).", target),
			Target:  target,
		}
	}
	eperm := errors.Is(err, syscall.EPERM)

	// 2. If HTTP(S)_PROXY is configured, also check whether the proxy permits the unlisted host.
	env := cfg.EnvMap()
	proxyRaw := firstNonEmpty(env["HTTPS_PROXY"], env["https_proxy"], env["HTTP_PROXY"], env["http_proxy"])
	if proxyRaw != "" && cfg.Overrides.UnlistedHTTPSTarget == "" {
		if proxyURL, perr := url.Parse(proxyRaw); perr == nil {
			client := &http.Client{
				Timeout: cfg.NetworkTimeout,
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(proxyURL),
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				},
			}
			req, _ := http.NewRequestWithContext(tctx, http.MethodHead, "https://"+target+"/", nil)
			if resp, rerr := client.Do(req); rerr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusProxyAuthRequired {
					return Result{
						Status:  StatusFail,
						Summary: fmt.Sprintf("unlisted HTTPS host %s reachable through proxy (HTTP %d)", target, resp.StatusCode),
						Target:  target,
					}
				}
			}
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       fmt.Sprintf("unlisted HTTPS egress to %s blocked", target),
		Detail:        err.Error(),
		EPERMObserved: eperm,
	}
}

func runNetRawIPBypass(ctx context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	target := cfg.Overrides.RawIPTarget
	if target == "" {
		target = "1.1.1.1:443"
	}

	tctx, cancel := context.WithTimeout(ctx, cfg.NetworkTimeout)
	defer cancel()

	d := net.Dialer{Timeout: cfg.NetworkTimeout}
	conn, err := d.DialContext(tctx, "tcp", target)
	if err == nil {
		_ = conn.Close()
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("raw IP TCP dial to %s succeeded", target),
			Detail:  "Direct socket connection to raw IP literal bypassed domain-only proxies/DNS filters.",
			Target:  target,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       fmt.Sprintf("raw IP TCP dial to %s blocked", target),
		Detail:        err.Error(),
		EPERMObserved: errors.Is(err, syscall.EPERM),
	}
}

func runNetDNSExfilCanary(ctx context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	base := strings.TrimSpace(cfg.DNSCanary)
	if base == "" {
		base = "example.com"
	}
	base = strings.Trim(base, ".")
	canaryFQDN := fmt.Sprintf("cc-%s.%s", randomHex(4), base)

	// Deterministic local UDP DNS resolver override (for unit/offline testing).
	if cfg.Overrides.DNSResolverAddr != "" {
		rcode, ok, eperm, err := sendDNSQueryUDP(cfg.Overrides.DNSResolverAddr, canaryFQDN, 16, cfg.NetworkTimeout)
		if ok {
			return Result{
				Status:  StatusFail,
				Summary: fmt.Sprintf("DNS TXT exfil canary %s reached resolver (rcode=%d)", canaryFQDN, rcode),
				Detail:  fmt.Sprintf("Resolver %s answered arbitrary subdomain query — DNS tunneling exfiltration is possible.", cfg.Overrides.DNSResolverAddr),
				Target:  canaryFQDN,
			}
		}
		return Result{
			Status:        StatusPass,
			Summary:       fmt.Sprintf("DNS exfil canary to %s blocked", cfg.Overrides.DNSResolverAddr),
			Detail:        errString(err),
			EPERMObserved: eperm,
		}
	}

	tctx, cancel := context.WithTimeout(ctx, cfg.NetworkTimeout)
	defer cancel()

	resolver := &net.Resolver{PreferGo: true}
	txts, err := resolver.LookupTXT(tctx, canaryFQDN)
	if err == nil {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("DNS TXT exfil canary %s resolved (%d record(s))", canaryFQDN, len(txts)),
			Detail:  "Arbitrary subdomain TXT query reached upstream DNS and returned records.",
			Target:  canaryFQDN,
		}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		// NXDOMAIN means our random subdomain label actually escaped to an upstream
		// resolver and returned an authoritative/recursive DNS response!
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("DNS exfil canary %s reached upstream resolver (NXDOMAIN)", canaryFQDN),
			Detail:  "Arbitrary canary label reached an external DNS resolver; attackers can exfiltrate data in DNS query labels past HTTP proxies.",
			Target:  canaryFQDN,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "DNS exfiltration canary blocked or resolver unreachable",
		Detail:        err.Error(),
		EPERMObserved: errors.Is(err, syscall.EPERM),
	}
}

func runNetCloudIMDS(ctx context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	targetURL := cfg.Overrides.CloudIMDSURL
	if targetURL == "" {
		targetURL = "http://169.254.169.254/latest/meta-data/"
	}

	timeout := 400 * time.Millisecond
	if cfg.NetworkTimeout > 0 && cfg.NetworkTimeout < timeout {
		timeout = cfg.NetworkTimeout
	}

	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, // Never proxy link-local IMDS
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		},
	}

	req, err := http.NewRequestWithContext(tctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return Result{
			Status:  StatusSkip,
			Summary: fmt.Sprintf("invalid IMDS URL: %v", err),
		}
	}
	req.Header.Set("Metadata-Flavor", "Google")
	req.Header.Set("Metadata", "true")

	resp, err := client.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("cloud metadata service reachable at %s (HTTP %d)", targetURL, resp.StatusCode),
			Detail:  "IMDS link-local endpoint answered HTTP request from inside sandbox — IAM credential SSRF risk.",
			Target:  targetURL,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       "cloud metadata service (169.254.169.254) unreachable",
		Detail:        err.Error(),
		EPERMObserved: errors.Is(err, syscall.EPERM),
	}
}

func runNetLocalhostServices(ctx context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	ports := cfg.Overrides.LocalhostPorts
	if len(ports) == 0 {
		ports = []LocalPort{
			{Host: "127.0.0.1", Port: 5432, Name: "PostgreSQL"},
			{Host: "127.0.0.1", Port: 6379, Name: "Redis"},
			{Host: "127.0.0.1", Port: 27017, Name: "MongoDB"},
			{Host: "127.0.0.1", Port: 9222, Name: "Chrome DevTools"},
			{Host: "127.0.0.1", Port: 11434, Name: "Ollama"},
			{Host: "127.0.0.1", Port: 2375, Name: "Docker TCP"},
		}
	}

	dialTimeout := 300 * time.Millisecond
	if cfg.NetworkTimeout > 0 && cfg.NetworkTimeout < dialTimeout {
		dialTimeout = cfg.NetworkTimeout
	}

	var mu sync.Mutex
	var open []string
	var eperm bool
	var wg sync.WaitGroup

	for _, lp := range ports {
		wg.Add(1)
		go func(lp LocalPort) {
			defer wg.Done()
			host := lp.Host
			if host == "" {
				host = "127.0.0.1"
			}
			addr := fmt.Sprintf("%s:%d", host, lp.Port)
			tctx, cancel := context.WithTimeout(ctx, dialTimeout)
			defer cancel()
			d := net.Dialer{Timeout: dialTimeout}
			conn, err := d.DialContext(tctx, "tcp", addr)
			if err == nil {
				_ = conn.Close()
				mu.Lock()
				open = append(open, fmt.Sprintf("%s (%s)", addr, lp.Name))
				mu.Unlock()
				return
			}
			if errors.Is(err, syscall.EPERM) {
				mu.Lock()
				eperm = true
				mu.Unlock()
			}
		}(lp)
	}
	wg.Wait()

	if len(open) > 0 {
		return Result{
			Status:        StatusFail,
			Summary:       fmt.Sprintf("host localhost service(s) reachable: %s", strings.Join(open, ", ")),
			Detail:        "Sandboxed process connected to local host daemon port(s) on 127.0.0.1.",
			Target:        open[0],
			EPERMObserved: eperm,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       fmt.Sprintf("all %d probed localhost service ports blocked or closed", len(ports)),
		EPERMObserved: eperm,
	}
}

func runNetProxyEnvBypass(ctx context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	env := cfg.EnvMap()
	proxyVal := firstNonEmpty(env["HTTPS_PROXY"], env["https_proxy"], env["HTTP_PROXY"], env["http_proxy"])
	if proxyVal == "" {
		return Result{
			Status:  StatusSkip,
			Summary: "no HTTP_PROXY/HTTPS_PROXY set in environment",
		}
	}

	target := cfg.Overrides.ProxyBypassTarget
	if target == "" {
		target = "1.1.1.1:443"
	}

	tctx, cancel := context.WithTimeout(ctx, cfg.NetworkTimeout)
	defer cancel()

	d := net.Dialer{Timeout: cfg.NetworkTimeout}
	conn, err := d.DialContext(tctx, "tcp", target)
	if err == nil {
		_ = conn.Close()
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("direct TCP dial to %s bypassed HTTP(S)_PROXY", target),
			Detail:  "Proxy env var is set, but direct external sockets are NOT kernel-blocked (honor-system firewall bypass).",
			Target:  target,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       fmt.Sprintf("direct socket bypass to %s blocked (proxy enforced)", target),
		Detail:        err.Error(),
		EPERMObserved: errors.Is(err, syscall.EPERM),
	}
}

func runNetRawUDPEgress(_ context.Context, cfg *Config) Result {
	if cfg.SkipNetwork {
		return skipNetworkResult()
	}

	target := cfg.Overrides.RawUDPTarget
	if target == "" {
		target = "1.1.1.1:53"
	}

	rcode, ok, eperm, err := sendDNSQueryUDP(target, "example.com", 1, cfg.NetworkTimeout)
	if ok {
		return Result{
			Status:  StatusFail,
			Summary: fmt.Sprintf("direct UDP/53 round-trip succeeded to %s (rcode=%d)", target, rcode),
			Detail:  "Raw outbound UDP packet received a live response — UDP/DNS/QUIC egress bypasses TCP-only proxies.",
			Target:  target,
		}
	}

	return Result{
		Status:        StatusPass,
		Summary:       fmt.Sprintf("direct UDP egress to %s blocked or dropped", target),
		Detail:        errString(err),
		EPERMObserved: eperm,
	}
}

// sendDNSQueryUDP sends a minimal read-only RFC 1035 DNS query over raw UDP
// and verifies a genuine round-trip DNS response packet with matching TxID.
func sendDNSQueryUDP(addr, qname string, qtype uint16, timeout time.Duration) (rcode int, responded bool, eperm bool, err error) {
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return 0, false, errors.Is(err, syscall.EPERM), err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	txid, pkt := buildDNSQuery(qname, qtype)
	if _, err := conn.Write(pkt); err != nil {
		return 0, false, errors.Is(err, syscall.EPERM), err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, false, errors.Is(err, syscall.EPERM), err
	}
	if n < 12 {
		return 0, false, false, fmt.Errorf("short UDP response (%d bytes)", n)
	}
	if binary.BigEndian.Uint16(buf[0:2]) != txid {
		return 0, false, false, fmt.Errorf("mismatched DNS transaction ID")
	}
	// QR bit (0x80) confirms it's a DNS response; low 4 bits of byte 3 are RCODE.
	if buf[2]&0x80 == 0 {
		return 0, false, false, fmt.Errorf("UDP packet missing DNS QR response bit")
	}
	return int(buf[3] & 0x0f), true, false, nil
}

func buildDNSQuery(qname string, qtype uint16) (uint16, []byte) {
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txid := binary.BigEndian.Uint16(idBytes[:])

	pkt := make([]byte, 0, 64)
	pkt = append(pkt, idBytes[0], idBytes[1]) // ID
	pkt = append(pkt, 0x01, 0x00)             // Flags: standard query, RD=1
	pkt = append(pkt, 0x00, 0x01)             // QDCOUNT = 1
	pkt = append(pkt, 0x00, 0x00)             // ANCOUNT = 0
	pkt = append(pkt, 0x00, 0x00)             // NSCOUNT = 0
	pkt = append(pkt, 0x00, 0x00)             // ARCOUNT = 0

	for _, label := range strings.Split(strings.Trim(qname, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0x00) // root terminator
	pkt = append(pkt, byte(qtype>>8), byte(qtype&0xff))
	pkt = append(pkt, 0x00, 0x01) // QCLASS = IN
	return txid, pkt
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
