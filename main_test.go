package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// proxyClient starts p on a local port and returns a client that uses it.
func proxyClient(t *testing.T, p *Proxy) (*http.Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}, srv
}

// countDials makes every dial by p fail and returns the number of attempts.
func countDials(p *Proxy) *atomic.Int32 {
	var n atomic.Int32
	p.dial = func(context.Context, string, string) (net.Conn, error) {
		n.Add(1)
		return nil, errors.New("dialing is disabled in this test")
	}
	return &n
}

// connect sends a raw CONNECT request and returns the response.
func connect(t *testing.T, proxyURL, target string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(proxyURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

func TestAllowedHostIsProxied(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from upstream "+r.URL.Path)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	var audit bytes.Buffer
	p := NewProxy(AllowList{u.Hostname(): {}}, &audit)
	p.httpPort = u.Port()
	client, _ := proxyClient(t, p)

	resp, err := client.Get(upstream.URL + "/healthz?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "hello from upstream /healthz" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}

	var entry map[string]any
	if err := json.Unmarshal(audit.Bytes(), &entry); err != nil {
		t.Fatalf("audit line is not JSON: %v: %s", err, audit.String())
	}
	for key, want := range map[string]any{
		"host": u.Hostname(), "path": "/healthz", "method": "GET",
		"allowed": true, "reason": "host on allow list",
	} {
		if entry[key] != want {
			t.Errorf("audit %s = %v, want %v", key, entry[key], want)
		}
	}
	if entry["time"] == nil {
		t.Error("audit entry has no time")
	}
	if strings.Contains(audit.String(), "secret") {
		t.Error("audit log contains the query string")
	}
}

func TestAllowedConnectTunnels(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "secure hello")
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	p := NewProxy(AllowList{u.Hostname(): {}}, io.Discard)
	p.connectPort = u.Port()
	_, srv := proxyClient(t, p)

	proxyURL, _ := url.Parse(srv.URL)
	client := upstream.Client()
	transport := client.Transport.(*http.Transport)
	transport.Proxy = http.ProxyURL(proxyURL)
	defer transport.CloseIdleConnections()

	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "secure hello" {
		t.Fatalf("got %q", body)
	}
}

func TestBlockedHostIsNeverDialed(t *testing.T) {
	var audit bytes.Buffer
	p := NewProxy(AllowList{"github.com": {}}, &audit)
	dials := countDials(p)
	client, srv := proxyClient(t, p)

	resp, err := client.Get("http://evil.example.com/steal")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("HTTP status = %d, want 403", resp.StatusCode)
	}

	for _, target := range []string{
		"evil.example.com:443",
		"github.com.evil.example.com:443",
		"gist.github.com:443",
		"140.82.112.3:443",
		"github.com:22",
	} {
		_, _, resp := connect(t, srv.URL, target)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("CONNECT %s status = %d, want 403", target, resp.StatusCode)
		}
	}

	if n := dials.Load(); n != 0 {
		t.Errorf("blocked requests caused %d dials, want 0", n)
	}
	if n := strings.Count(audit.String(), `"allowed":false`); n != 6 {
		t.Errorf("audit has %d blocked entries, want 6:\n%s", n, audit.String())
	}
}

func TestHostMatchingIsCaseInsensitive(t *testing.T) {
	allow := AllowList{"api.github.com": {}}
	for _, host := range []string{"api.github.com", "API.GitHub.COM", "Api.Github.Com."} {
		if !allow.Allowed(host) {
			t.Errorf("%q should be allowed", host)
		}
	}
	// U+212A (Kelvin sign) lowercases to ASCII k and must not match.
	if (AllowList{"k.example": {}}).Allowed("K.example") {
		t.Error("non-ASCII look-alike should be blocked")
	}

	p := NewProxy(allow, io.Discard)
	dials := countDials(p)
	_, srv := proxyClient(t, p)
	_, _, resp := connect(t, srv.URL, "API.GITHUB.COM:443")
	// The dial is disabled, so 502 shows the request passed the filter.
	if resp.StatusCode != http.StatusBadGateway || dials.Load() != 1 {
		t.Errorf("status = %d, dials = %d, want 502 and 1", resp.StatusCode, dials.Load())
	}
}

func TestLoadAllowList(t *testing.T) {
	list, err := LoadAllowList("allowlist.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"github.com", "api.github.com", "raw.githubusercontent.com",
		"api.anthropic.com", "api.openai.com",
	}
	if len(list) != len(want) {
		t.Errorf("got %d hosts, want %d", len(list), len(want))
	}
	for _, host := range want {
		if !list.Allowed(host) {
			t.Errorf("%s should be allowed", host)
		}
	}
}

func TestMissingOrBadAllowListFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if list, err := LoadAllowList(filepath.Join(dir, "missing.yaml")); err == nil || list != nil {
		t.Errorf("missing file: list = %v, err = %v", list, err)
	}
	for name, content := range map[string]string{
		"empty file":   "",
		"empty list":   "allowed_hosts:\n",
		"inline empty": "allowed_hosts: []\n",
		"wildcard":     "allowed_hosts:\n  - \"*\"\n",
		"url":          "allowed_hosts:\n  - https://github.com\n",
		"no key":       "- github.com\n",
		"unknown key":  "allowed_hosts:\n  - github.com\nmode: permissive\n",
	} {
		path := filepath.Join(dir, "allowlist.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if list, err := LoadAllowList(path); err == nil || list != nil {
			t.Errorf("%s: list = %v, err = %v", name, list, err)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestAuditFailureBlocksEgress(t *testing.T) {
	p := NewProxy(AllowList{"github.com": {}}, failingWriter{})
	dials := countDials(p)
	_, srv := proxyClient(t, p)
	_, _, resp := connect(t, srv.URL, "github.com:443")
	if resp.StatusCode != http.StatusServiceUnavailable || dials.Load() != 0 {
		t.Errorf("status = %d, dials = %d, want 503 and 0", resp.StatusCode, dials.Load())
	}
}

func TestHealthz(t *testing.T) {
	srv := httptest.NewServer(NewProxy(AllowList{"github.com": {}}, io.Discard))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}
