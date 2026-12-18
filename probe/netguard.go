package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"code.dny.dev/ssrf"
	"golang.org/x/net/idna"
)

var (
	// ErrInvalidHost is returned when the requested host is not a valid multi-label DNS name.
	ErrInvalidHost = errors.New("invalid hostname")
	// ErrBlockedTarget is returned when an IP or hostname is blocked by SSRF policy.
	ErrBlockedTarget = errors.New("target blocked by SSRF policy")

	hostnameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	ipv4LikeRe = regexp.MustCompile(`^\d+(?:\.\d+)+$`)
)

// Apply IDNA before length and reserved-name checks, just like the hosted UI.
func normalizeName(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0 {
		var err error
		s, err = idna.Lookup.ToASCII(s)
		if err != nil {
			return ""
		}
	}
	return strings.TrimRight(s, ".")
}

// CleanHostname normalizes and validates a public DNS hostname.
// When allowPrivate is true (local CLI only), localhost, single-label names, and IP literals are permitted.
func CleanHostname(raw string, allowPrivate bool) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: empty host", ErrInvalidHost)
	}
	if i := strings.Index(s, "://"); i > 0 {
		s = s[i+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))

	// Strip optional :port (handling bracketed IPv6 literals for local CLI).
	if strings.HasPrefix(s, "[") {
		if !allowPrivate {
			return "", fmt.Errorf("%w: IP literals are not allowed", ErrInvalidHost)
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.Trim(s, "[]")
		}
	} else if strings.Count(s, ":") == 1 {
		if h, p, err := net.SplitHostPort(s); err == nil {
			if !allowPrivate && p != "443" {
				return "", fmt.Errorf("%w: hosted Web checks require port 443", ErrInvalidHost)
			}
			if _, perr := strconv.Atoi(p); perr == nil {
				s = h
			}
		}
	}

	s = normalizeName(s)
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("%w: invalid length", ErrInvalidHost)
	}

	if addr, err := netip.ParseAddr(s); err == nil {
		if !allowPrivate {
			return "", fmt.Errorf("%w: raw IP addresses are not allowed", ErrInvalidHost)
		}
		return addr.Unmap().String(), nil
	}

	if ipv4LikeRe.MatchString(s) {
		return "", fmt.Errorf("%w: numeric IP literal is not allowed", ErrInvalidHost)
	}

	if allowPrivate {
		// Permit localhost / single-label internal DNS names only in explicit local CLI mode.
		if !strings.Contains(s, ".") {
			if regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(s) {
				return s, nil
			}
			return "", fmt.Errorf("%w: %q", ErrInvalidHost, s)
		}
		if hostnameRe.MatchString(s) {
			return s, nil
		}
		return "", fmt.Errorf("%w: %q", ErrInvalidHost, s)
	}

	if !hostnameRe.MatchString(s) {
		return "", fmt.Errorf("%w: %q", ErrInvalidHost, s)
	}
	if isBlockedPublicSuffix(s) {
		return "", fmt.Errorf("%w: reserved local domain %q", ErrBlockedTarget, s)
	}
	return s, nil
}

// IsAllowedHostedSSHPort returns true for standard SSH port 22, SSH-over-443,
// and unprivileged custom ports (1024..65535) to prevent low-port scanning abuse.
func IsAllowedHostedSSHPort(port int) bool {
	return port == 22 || port == 443 || (port >= 1024 && port <= 65535)
}

// CleanSSHTarget parses and validates an SSH target (hostname, public IPv4/IPv6,
// optional user@, optional ssh:// scheme, and optional :port).
// In hosted mode (allowPrivate == false), public IPv4/IPv6 literals are allowed
// after passing SSRF checks, while private/loopback/metadata IPs and reserved
// suffixes are blocked with ErrBlockedTarget.
func CleanSSHTarget(raw string, explicitPort int, allowPrivate bool) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, fmt.Errorf("%w: empty SSH target", ErrInvalidHost)
	}
	if i := strings.Index(s, "://"); i > 0 {
		s = s[i+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))

	parsedPort := 0
	if strings.HasPrefix(s, "[") {
		if h, p, err := net.SplitHostPort(s); err == nil {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", 0, fmt.Errorf("%w: invalid port %q", ErrInvalidHost, p)
			}
			s = h
			parsedPort = n
		} else if strings.HasSuffix(s, "]") {
			s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		} else {
			return "", 0, fmt.Errorf("%w: malformed bracketed IPv6 target %q", ErrInvalidHost, s)
		}
	} else if strings.Count(s, ":") == 1 {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, fmt.Errorf("%w: invalid host:port %q", ErrInvalidHost, s)
		}
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("%w: invalid port %q", ErrInvalidHost, p)
		}
		s = h
		parsedPort = n
	}

	port := parsedPort
	if explicitPort > 0 {
		port = explicitPort
	}
	if port == 0 {
		port = 22
	}
	if port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("%w: invalid port %d", ErrInvalidHost, port)
	}
	if !allowPrivate && !IsAllowedHostedSSHPort(port) {
		return "", 0, fmt.Errorf("%w: hosted SSH checks allow port 22, 443, or 1024-65535 (got %d)", ErrInvalidHost, port)
	}

	s = normalizeName(s)
	if s == "" || len(s) > 253 {
		return "", 0, fmt.Errorf("%w: invalid target length", ErrInvalidHost)
	}

	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if !allowPrivate {
			netName := "tcp4"
			if addr.Is6() {
				netName = "tcp6"
			}
			g := newNetGuard(false, uint16(port))
			if err := g.checkIP(addr, uint16(port), netName); err != nil {
				return "", 0, err
			}
		}
		return addr.String(), port, nil
	}

	if ipv4LikeRe.MatchString(s) {
		return "", 0, fmt.Errorf("%w: malformed IPv4 address %q", ErrInvalidHost, s)
	}

	if allowPrivate {
		if !strings.Contains(s, ".") {
			if regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(s) {
				return s, port, nil
			}
			return "", 0, fmt.Errorf("%w: %q", ErrInvalidHost, s)
		}
		if hostnameRe.MatchString(s) {
			return s, port, nil
		}
		return "", 0, fmt.Errorf("%w: %q", ErrInvalidHost, s)
	}

	if isBlockedPublicSuffix(s) {
		return "", 0, fmt.Errorf("%w: reserved local domain %q", ErrBlockedTarget, s)
	}
	if !hostnameRe.MatchString(s) {
		return "", 0, fmt.Errorf("%w: %q", ErrInvalidHost, s)
	}
	return s, port, nil
}

func isBlockedPublicSuffix(host string) bool {
	blocked := []string{
		".localhost",
		".local",
		".internal",
		".arpa",
		".home.arpa",
		".localdomain",
	}
	if host == "localhost" {
		return true
	}
	for _, suffix := range blocked {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// netGuard enforces IANA special-purpose IP blocking via code.dny.dev/ssrf
// at socket dial time (eliminating DNS rebinding TOCTOU gaps).
type netGuard struct {
	allowPrivate bool
	guardian     *ssrf.Guardian
}

func newNetGuard(allowPrivate bool, allowedPorts ...uint16) *netGuard {
	opts := []ssrf.Option{
		ssrf.WithNetworks("tcp4", "tcp6", "udp4", "udp6"),
	}
	if len(allowedPorts) > 0 {
		opts = append(opts, ssrf.WithPorts(allowedPorts...))
	} else {
		opts = append(opts, ssrf.WithAnyPort())
	}
	return &netGuard{
		allowPrivate: allowPrivate,
		guardian:     ssrf.New(opts...),
	}
}

func (g *netGuard) checkIP(ip netip.Addr, port uint16, network string) error {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid IP", ErrBlockedTarget)
	}
	if g.allowPrivate {
		return nil
	}
	if err := g.guardian.Safe(network, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil); err != nil {
		return fmt.Errorf("%w: %v", ErrBlockedTarget, err)
	}
	return nil
}

func (g *netGuard) dialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if !g.allowPrivate {
		d.Control = g.guardian.Safe
	}
	return d
}

// resolveSafeIPs resolves A and AAAA records for host and drops any IP disallowed by SSRF policy.
func (g *netGuard) resolveSafeIPs(ctx context.Context, host string, port uint16) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		netName := "tcp4"
		if addr.Is6() {
			netName = "tcp6"
		}
		if err := g.checkIP(addr, port, netName); err != nil {
			return nil, err
		}
		return []netip.Addr{addr}, nil
	}

	rawIPs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(rawIPs) == 0 {
		return nil, fmt.Errorf("no DNS A/AAAA records found for %s", host)
	}

	var v4, v6 []netip.Addr
	seen := make(map[netip.Addr]struct{}, len(rawIPs))
	blockedCount := 0
	for _, raw := range rawIPs {
		ip := raw.Unmap()
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		netName := "tcp4"
		if ip.Is6() {
			netName = "tcp6"
		}
		if err := g.checkIP(ip, port, netName); err != nil {
			blockedCount++
			continue
		}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}

	if len(v4) == 0 && len(v6) == 0 {
		if blockedCount > 0 {
			return nil, fmt.Errorf("%w: all resolved IPs for %s are private or reserved", ErrBlockedTarget, host)
		}
		return nil, fmt.Errorf("no usable IPs resolved for %s", host)
	}

	// Interleave IPv4 and IPv6 so dual-stack probing covers both families cleanly.
	var out []netip.Addr
	maxLen := len(v4)
	if len(v6) > maxLen {
		maxLen = len(v6)
	}
	for i := 0; i < maxLen; i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out, nil
}

// safeHTTPClient returns an HTTPS-only client with dial-time SSRF protection and bounded redirects.
func (g *netGuard) safeHTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext:           g.dialer(timeout).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect to non-HTTPS scheme %q", ErrBlockedTarget, req.URL.Scheme)
			}
			if _, err := CleanHostname(req.URL.Hostname(), g.allowPrivate); err != nil {
				return err
			}
			return nil
		},
	}
}

func validateHTTPSURL(raw string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("%w: expected https scheme", ErrBlockedTarget)
	}
	if _, err := CleanHostname(u.Hostname(), allowPrivate); err != nil {
		return nil, err
	}
	if p := u.Port(); p != "" && p != "443" && !allowPrivate {
		return nil, fmt.Errorf("%w: non-443 port %s blocked", ErrBlockedTarget, p)
	}
	return u, nil
}

// sanitizeProbeErr prevents internal IP/DNS oracle leaks by redacting SSRF policy
// errors (which otherwise include the resolved internal IP address).
func sanitizeProbeErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrBlockedTarget) ||
		errors.Is(err, ssrf.ErrProhibitedIP) ||
		errors.Is(err, ssrf.ErrProhibitedPort) ||
		errors.Is(err, ssrf.ErrProhibitedNetwork) ||
		strings.Contains(err.Error(), "prohibited IP address") ||
		strings.Contains(err.Error(), "prohibited port") {
		return "blocked by SSRF policy"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "Host lookup failed"
	}
	return sanitizeSingleLine(err.Error(), 180)
}

// sanitizeSingleLine strips newlines and ASCII control characters from remote-supplied text
// to defend against log/Markdown/prompt injection.
func sanitizeSingleLine(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
		if maxLen > 0 && b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// setConnDeadline bounds conn with the tighter of pctx's deadline or fallback timeout.
func setConnDeadline(conn net.Conn, ctx context.Context, fallback time.Duration) {
	dl := time.Now().Add(fallback)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
}

// formatURLHost brackets IPv6 literals for valid https:// URLs in local CLI mode.
func formatURLHost(host string, port int) string {
	if port != 443 {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		return "[" + addr.String() + "]"
	}
	return host
}
