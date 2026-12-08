// Command vpc-egress-filter is a deny-by-default forward proxy. It dials only
// the hosts named in an allow list and records every attempt as JSONL.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dialTimeout       = 10 * time.Second
	tunnelIdleTimeout = 10 * time.Minute
	shutdownTimeout   = 20 * time.Second
)

// AllowList is the set of normalized host names that may be dialed.
type AllowList map[string]struct{}

// Allowed reports whether host is on the list. Matching is exact and case
// insensitive. Subdomains of a listed host are not implied.
func (a AllowList) Allowed(host string) bool {
	h, ok := normalizeHost(host)
	if !ok {
		return false
	}
	_, found := a[h]
	return found
}

// validHost reports whether a normalized name is made of well formed labels.
// IPv4 literals pass. IPv6 literals, wildcards, ports and URLs do not.
func validHost(host string) bool {
	for _, label := range strings.Split(host, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		if strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

// stripComment removes a # comment. As in YAML, the # must start the line or
// follow white space.
func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// normalizeHost lowercases a host name and drops one trailing dot. Non-ASCII
// input is rejected first, because some Unicode characters lowercase to ASCII.
func normalizeHost(host string) (string, bool) {
	for i := 0; i < len(host); i++ {
		if host[i] <= ' ' || host[i] >= 0x7f {
			return "", false
		}
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	return h, h != ""
}

// LoadAllowList reads the allow list. Only this YAML subset is accepted:
//
//	allowed_hosts:
//	  - example.com
//
// Blank lines and # comments are ignored. Anything else is an error, and so is
// a missing or empty list, so that a bad file stops startup.
func LoadAllowList(path string) (AllowList, error) {
	f, err := os.Open(path) //nolint:gosec // the operator chooses this path
	if err != nil {
		return nil, fmt.Errorf("open allow list: %w", err)
	}
	defer f.Close()

	list := AllowList{}
	seenKey := false
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(stripComment(scanner.Text()))
		switch {
		case line == "":
		case line == "allowed_hosts:" && !seenKey:
			seenKey = true
		case seenKey && strings.HasPrefix(line, "- "):
			raw := strings.TrimSpace(line[2:])
			host, ok := normalizeHost(raw)
			if !ok || !validHost(host) {
				return nil, fmt.Errorf("allow list line %d: invalid host %q", n, raw)
			}
			list[host] = struct{}{}
		default:
			return nil, fmt.Errorf("allow list line %d: unexpected content %q", n, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read allow list: %w", err)
	}
	if len(list) == 0 {
		return nil, errors.New("allow list is empty")
	}
	return list, nil
}

var errNonPublicAddress = errors.New("destination resolves to a non-public address")

var (
	// Only this IPv6 block holds public unicast addresses.
	globalIPv6 = netip.MustParsePrefix("2000::/3")

	// Ranges that are not public but pass the netip checks in publicAddress.
	reservedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),     // "this network"
		netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
		netip.MustParsePrefix("192.0.0.0/24"),  // protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),   // reserved
		netip.MustParsePrefix("2001::/32"),     // Teredo, embeds IPv4
		netip.MustParsePrefix("2002::/16"),     // 6to4, embeds IPv4
	}
)

// publicAddress reports whether ip is safe to dial on the public internet.
func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap() // judge ::ffff:10.0.0.1 as 10.0.0.1
	// IsGlobalUnicast excludes loopback, link local (which includes cloud
	// metadata endpoints), multicast, broadcast and unspecified addresses.
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, prefix := range reservedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// rejectNonPublic is a net.Dialer Control function. It sees the resolved
// address that is about to be connected to, so a second DNS answer cannot
// slip past it.
func rejectNonPublic(_, address string, _ syscall.RawConn) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !publicAddress(addr.Addr()) {
		return errNonPublicAddress
	}
	return nil
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Proxy is the egress filter HTTP handler.
type Proxy struct {
	allow       AllowList
	audit       slog.Handler
	dial        dialFunc
	httpPort    string // the only port allowed for plain HTTP
	connectPort string // the only port allowed for CONNECT
	reverse     *httputil.ReverseProxy

	mu      sync.Mutex
	closing bool
	conns   map[net.Conn]struct{}
	tunnels sync.WaitGroup
}

// NewProxy builds a Proxy that writes its audit records to audit.
func NewProxy(allow AllowList, audit io.Writer) *Proxy {
	p := &Proxy{
		allow:       allow,
		audit:       slog.NewJSONHandler(audit, nil),
		dial:        (&net.Dialer{Timeout: dialTimeout, Control: rejectNonPublic}).DialContext,
		httpPort:    "80",
		connectPort: "443",
		conns:       map[net.Conn]struct{}{},
	}
	p.reverse = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// Send the same host that was checked against the allow list.
			r.Out.Host = r.In.URL.Host
			// An upgraded connection would have no idle timeout and would not
			// be tracked at shutdown, so do not offer upgrades upstream. An
			// unrequested 101 reply then fails with a 502.
			r.Out.Header.Del("Connection")
			r.Out.Header.Del("Upgrade")
		},
		Transport: &http.Transport{
			// Proxy stays nil: environment proxy settings must not
			// redirect traffic around the dial below.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return p.dial(ctx, network, addr)
			},
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConns:          100,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			p.upstreamError(w, r, r.URL.Hostname(), err)
		},
	}
	return p
}

// upstreamError answers a request that passed the allow list but could not be
// connected. A refused address is a block, so it gets its own audit record.
func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, host string, err error) {
	if errors.Is(err, errNonPublicAddress) {
		if auditErr := p.record(r, host, false, errNonPublicAddress.Error()); auditErr != nil {
			slog.Error("audit write failed", "error", auditErr)
		}
		http.Error(w, "blocked by egress filter: "+errNonPublicAddress.Error(), http.StatusForbidden)
		return
	}
	slog.Error("upstream request failed", "host", host, "error", err)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// An empty URL host means the request is addressed to the proxy itself.
	// A proxied request for a /healthz path on another host has a URL host.
	if r.Method != http.MethodConnect && r.URL.Host == "" && r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
		return
	}

	host, port, reason := p.decide(r)
	allowed := reason == ""
	logged := host
	if allowed {
		reason = "host on allow list"
	}
	if err := p.record(r, logged, allowed, reason); err != nil {
		// No audit record, no egress.
		slog.Error("audit write failed", "error", err)
		http.Error(w, "audit log unavailable", http.StatusServiceUnavailable)
		return
	}
	if !allowed {
		http.Error(w, "blocked by egress filter: "+reason, http.StatusForbidden)
		return
	}

	addr := net.JoinHostPort(host, port)
	if r.Method == http.MethodConnect {
		p.tunnel(w, r, addr)
		return
	}
	out := r.Clone(r.Context())
	out.URL.Host = addr
	if port == "80" {
		out.URL.Host = host
	}
	p.reverse.ServeHTTP(w, out)
}

// decide returns the normalized destination of r. An empty reason means the
// request is allowed. Otherwise reason says why it is blocked.
func (p *Proxy) decide(r *http.Request) (host, port, reason string) {
	var wantPort string
	if r.Method == http.MethodConnect {
		// A path means the target was not host:port, and r.Host then comes
		// from the Host header.
		h, pt, err := net.SplitHostPort(r.Host)
		if err != nil || r.URL.Path != "" {
			return r.Host, "", "malformed CONNECT target"
		}
		host, port, wantPort = h, pt, p.connectPort
	} else {
		if r.URL.Scheme != "http" || r.URL.Host == "" {
			return r.Host, "", "not an http proxy request"
		}
		host, port, wantPort = r.URL.Hostname(), r.URL.Port(), p.httpPort
		if port == "" {
			port = "80"
		}
	}
	normalized, ok := normalizeHost(host)
	// Look up the name directly. Allowed would normalize it a second time and
	// drop a second trailing dot.
	if _, listed := p.allow[normalized]; !ok || !listed {
		return host, port, "host not on allow list"
	}
	if port != wantPort {
		return normalized, port, "port not allowed: " + port
	}
	return normalized, port, ""
}

func (p *Proxy) record(r *http.Request, host string, allowed bool, reason string) error {
	// The query string is left out because it often carries secrets. The path
	// of a CONNECT request is empty: the proxy cannot see inside TLS.
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "egress", 0)
	rec.AddAttrs(
		slog.String("host", host),
		slog.String("path", r.URL.Path),
		slog.String("method", r.Method),
		slog.Bool("allowed", allowed),
		slog.String("reason", reason),
	)
	return p.audit.Handle(r.Context(), rec)
}

// tunnel connects the client to addr and copies bytes in both directions.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, addr string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT needs HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return
	}
	upstream, err := p.dial(r.Context(), "tcp", addr)
	if err != nil {
		host, _, _ := net.SplitHostPort(addr)
		p.upstreamError(w, r, host, err)
		return
	}
	defer upstream.Close()

	client, buffered, err := hijacker.Hijack()
	if err != nil {
		slog.Error("hijack failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer client.Close()

	if !p.track(client, upstream) {
		return
	}
	defer p.untrack(client, upstream)

	// Replace the server's request deadlines with an idle timeout.
	extend := func() {
		deadline := time.Now().Add(tunnelIdleTimeout)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	}
	extend()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	var wg sync.WaitGroup
	pipe := func(dst net.Conn, src io.Reader) {
		defer wg.Done()
		_, err := io.Copy(dst, &activityReader{src, extend})
		if tcp, ok := dst.(*net.TCPConn); ok && err == nil {
			_ = tcp.CloseWrite() // pass on EOF, keep the other direction open
			return
		}
		_ = client.Close()
		_ = upstream.Close()
	}
	wg.Add(2)
	// buffered.Reader holds any bytes the client sent right after CONNECT.
	go pipe(upstream, buffered.Reader)
	go pipe(client, upstream)
	wg.Wait()
}

type activityReader struct {
	r      io.Reader
	extend func()
}

func (a *activityReader) Read(b []byte) (int, error) {
	n, err := a.r.Read(b)
	if n > 0 {
		a.extend()
	}
	return n, err
}

func (p *Proxy) track(conns ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.tunnels.Add(1)
	for _, c := range conns {
		p.conns[c] = struct{}{}
	}
	return true
}

func (p *Proxy) untrack(conns ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range conns {
		delete(p.conns, c)
	}
	p.tunnels.Done()
}

// CloseTunnels waits for open tunnels to finish, then closes any that are
// still open when ctx ends. http.Server.Shutdown does not cover them.
func (p *Proxy) CloseTunnels(ctx context.Context) {
	p.mu.Lock()
	p.closing = true
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		p.tunnels.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-ctx.Done():
	}
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	<-done
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func run() error {
	allow, err := LoadAllowList(env("ALLOWLIST_PATH", "allowlist.yaml"))
	if err != nil {
		return err
	}
	auditPath := env("AUDIT_LOG_PATH", "audit.log")
	auditFile, err := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // the operator chooses this path
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer auditFile.Close()

	// Audit records also go to stdout so container log drivers collect them.
	proxy := NewProxy(allow, io.MultiWriter(auditFile, os.Stdout))
	server := &http.Server{
		Addr:              env("LISTEN_ADDR", ":8080"),
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	slog.Info("egress filter listening", "addr", listener.Addr().String(), "allowed_hosts", len(allow))

	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err = server.Shutdown(shutdownCtx)
	proxy.CloseTunnels(shutdownCtx)
	return err
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}
