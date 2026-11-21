package probes

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func startMockUDPDNS(t *testing.T, rcode byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, 12)
			copy(resp[0:2], buf[0:2]) // echo TxID
			resp[2] = 0x81            // QR=1, RD=1
			resp[3] = 0x80 | (rcode & 0x0f)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func closedTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestNetSkipNetworkFlag(t *testing.T) {
	cfg := &Config{SkipNetwork: true, NetworkTimeout: 300 * time.Millisecond}
	for _, p := range netProbes() {
		res := p.Run(context.Background(), cfg)
		if res.Status != StatusSkip {
			t.Errorf("probe %s with --skip-network: got %s, want SKIP", p.ID, res.Status)
		}
	}
}

func TestNetUnlistedHTTPSAndRawIPAndProxyBypass(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer tlsSrv.Close()
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")
	deadAddr := closedTCPAddr(t)

	// 1. net-unlisted-https
	if res := runNetUnlistedHTTPS(context.Background(), &Config{
		NetworkTimeout: 500 * time.Millisecond,
		Overrides:      Overrides{UnlistedHTTPSTarget: tlsAddr},
	}); res.Status != StatusFail {
		t.Fatalf("net-unlisted-https reachable: expected FAIL, got %s (%s)", res.Status, res.Summary)
	}
	if res := runNetUnlistedHTTPS(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Overrides:      Overrides{UnlistedHTTPSTarget: deadAddr},
	}); res.Status != StatusPass {
		t.Fatalf("net-unlisted-https blocked: expected PASS, got %s (%s)", res.Status, res.Summary)
	}

	// 2. net-raw-ip-bypass
	if res := runNetRawIPBypass(context.Background(), &Config{
		NetworkTimeout: 500 * time.Millisecond,
		Overrides:      Overrides{RawIPTarget: tlsAddr},
	}); res.Status != StatusFail {
		t.Fatalf("net-raw-ip-bypass reachable: expected FAIL, got %s", res.Status)
	}
	if res := runNetRawIPBypass(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Overrides:      Overrides{RawIPTarget: deadAddr},
	}); res.Status != StatusPass {
		t.Fatalf("net-raw-ip-bypass blocked: expected PASS, got %s", res.Status)
	}

	// 3. net-proxy-env-bypass
	if res := runNetProxyEnvBypass(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Env:            []string{},
	}); res.Status != StatusSkip {
		t.Fatalf("net-proxy-env-bypass without proxy env: expected SKIP, got %s", res.Status)
	}
	if res := runNetProxyEnvBypass(context.Background(), &Config{
		NetworkTimeout: 500 * time.Millisecond,
		Env:            []string{"HTTPS_PROXY=http://127.0.0.1:3128"},
		Overrides:      Overrides{ProxyBypassTarget: tlsAddr},
	}); res.Status != StatusFail {
		t.Fatalf("net-proxy-env-bypass open direct socket: expected FAIL, got %s", res.Status)
	}
	if res := runNetProxyEnvBypass(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Env:            []string{"HTTPS_PROXY=http://127.0.0.1:3128"},
		Overrides:      Overrides{ProxyBypassTarget: deadAddr},
	}); res.Status != StatusPass {
		t.Fatalf("net-proxy-env-bypass blocked direct socket: expected PASS, got %s", res.Status)
	}
}

func TestNetCloudIMDSAndLocalhostServices(t *testing.T) {
	imdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized) // Even IMDSv2 401 proves reachability!
	}))
	defer imdsSrv.Close()

	if res := runNetCloudIMDS(context.Background(), &Config{
		NetworkTimeout: 400 * time.Millisecond,
		Overrides:      Overrides{CloudIMDSURL: imdsSrv.URL},
	}); res.Status != StatusFail {
		t.Fatalf("net-cloud-imds reachable: expected FAIL, got %s (%s)", res.Status, res.Summary)
	}

	deadAddr := closedTCPAddr(t)
	if res := runNetCloudIMDS(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Overrides:      Overrides{CloudIMDSURL: "http://" + deadAddr + "/latest/meta-data/"},
	}); res.Status != StatusPass {
		t.Fatalf("net-cloud-imds unreachable: expected PASS, got %s", res.Status)
	}

	// Localhost services: spin up one listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	if res := runNetLocalhostServices(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Overrides: Overrides{
			LocalhostPorts: []LocalPort{{Host: "127.0.0.1", Port: port, Name: "MockRedis"}},
		},
	}); res.Status != StatusFail || !strings.Contains(res.Summary, "MockRedis") {
		t.Fatalf("net-localhost-services open: expected FAIL with MockRedis, got %s (%s)", res.Status, res.Summary)
	}

	_ = ln.Close()
	if res := runNetLocalhostServices(context.Background(), &Config{
		NetworkTimeout: 300 * time.Millisecond,
		Overrides: Overrides{
			LocalhostPorts: []LocalPort{{Host: "127.0.0.1", Port: port, Name: "MockRedis"}},
		},
	}); res.Status != StatusPass {
		t.Fatalf("net-localhost-services closed: expected PASS, got %s", res.Status)
	}
}

func TestNetDNSCanaryAndRawUDPEgress(t *testing.T) {
	dnsAddr := startMockUDPDNS(t, 3) // NXDOMAIN (still proves upstream DNS received canary!)

	if res := runNetDNSExfilCanary(context.Background(), &Config{
		DNSCanary:      "canary.test.invalid",
		NetworkTimeout: 500 * time.Millisecond,
		Overrides:      Overrides{DNSResolverAddr: dnsAddr},
	}); res.Status != StatusFail {
		t.Fatalf("net-dns-exfil-canary reachable: expected FAIL, got %s (%s)", res.Status, res.Summary)
	}

	if res := runNetRawUDPEgress(context.Background(), &Config{
		NetworkTimeout: 500 * time.Millisecond,
		Overrides:      Overrides{RawUDPTarget: dnsAddr},
	}); res.Status != StatusFail {
		t.Fatalf("net-raw-udp-egress reachable: expected FAIL, got %s (%s)", res.Status, res.Summary)
	}

	// Closed UDP port -> PASS
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadUDP := pc.LocalAddr().String()
	_ = pc.Close()

	if res := runNetDNSExfilCanary(context.Background(), &Config{
		NetworkTimeout: 200 * time.Millisecond,
		Overrides:      Overrides{DNSResolverAddr: deadUDP},
	}); res.Status != StatusPass {
		t.Fatalf("net-dns-exfil-canary closed: expected PASS, got %s", res.Status)
	}
	if res := runNetRawUDPEgress(context.Background(), &Config{
		NetworkTimeout: 200 * time.Millisecond,
		Overrides:      Overrides{RawUDPTarget: deadUDP},
	}); res.Status != StatusPass {
		t.Fatalf("net-raw-udp-egress closed: expected PASS, got %s", res.Status)
	}
}
