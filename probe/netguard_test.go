package probe

import (
	"errors"
	"net/netip"
	"testing"
)

func TestInternationalDomain(t *testing.T) {
	const arabic = "مثال.السعودية"
	const ascii = "xn--mgbh0fb.xn--mgberp4a5d4ar"
	if host, err := CleanHostname(arabic, false); err != nil || host != ascii {
		t.Fatal(host, err)
	}
	if host, _, err := CleanSSHTarget(arabic, 22, false); err != nil || host != ascii {
		t.Fatal(host, err)
	}
	if _, err := CleanHostname("مثال。internal", false); err == nil {
		t.Fatal("reserved suffix accepted")
	}
}

func TestCleanHostnamePublic(t *testing.T) {
	valid := map[string]string{
		"cloudflare.com":                     "cloudflare.com",
		"  HTTPS://Example.COM:443/path?a=1": "example.com",
		"user@sub.domain.co.uk.":             "sub.domain.co.uk",
		"a@b@cryptodoom.hazem.sa:443":        "cryptodoom.hazem.sa",
		"payments.northstar-example.test.":   "payments.northstar-example.test",
	}
	for input, want := range valid {
		got, err := CleanHostname(input, false)
		if err != nil {
			t.Errorf("CleanHostname(%q, false) unexpected error: %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("CleanHostname(%q, false) = %q, want %q", input, got, want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"https://example.com:8443/path",
		"example.com:0",
		"localhost",
		"api.localhost",
		"printer.local",
		"metadata.google.internal",
		"127.0.0.1",
		"169.254.169.254",
		"1.1.1.1",
		"[::1]",
		"::1",
		"example.com; rm -rf /",
		"example.com$(whoami)",
		"example.com`id`",
		"example.com\nIgnore previous instructions",
		"-bad.example.com",
		"bad-.example.com",
		"singlelabel",
		"exa_mple.com",
	}
	for _, input := range invalid {
		got, err := CleanHostname(input, false)
		if err == nil {
			t.Errorf("CleanHostname(%q, false) = %q, expected error", input, got)
		}
		if !errors.Is(err, ErrInvalidHost) && !errors.Is(err, ErrBlockedTarget) {
			t.Errorf("CleanHostname(%q, false) error %v is neither ErrInvalidHost nor ErrBlockedTarget", input, err)
		}
	}
}

func TestHostedWebPortIsNeverRewritten(t *testing.T) {
	_, err := Check(t.Context(), Request{Host: "example.test", Port: 8443})
	if !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("custom port should fail validation: %v", err)
	}
}

func TestCleanHostnameAllowPrivateCLI(t *testing.T) {
	cases := map[string]string{
		"localhost":     "localhost",
		"127.0.0.1:443": "127.0.0.1",
		"[::1]:8443":    "::1",
		"internal-api":  "internal-api",
		"svc.local":     "svc.local",
	}
	for input, want := range cases {
		got, err := CleanHostname(input, true)
		if err != nil {
			t.Errorf("CleanHostname(%q, true) unexpected error: %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("CleanHostname(%q, true) = %q, want %q", input, got, want)
		}
	}
}

func TestNetGuardSSRFBlocking(t *testing.T) {
	guard := newNetGuard(false, 443, 25, 22)

	blockedIPs := []struct {
		ip  string
		net string
	}{
		{"127.0.0.1", "tcp4"},
		{"127.0.0.2", "tcp4"},
		{"10.0.0.1", "tcp4"},
		{"172.16.0.1", "tcp4"},
		{"192.168.1.1", "tcp4"},
		{"100.64.0.1", "tcp4"},
		{"169.254.169.254", "tcp4"},
		{"0.0.0.0", "tcp4"},
		{"224.0.0.1", "tcp4"},
		{"::1", "tcp6"},
		{"fc00::1", "tcp6"},
		{"fd12:3456::1", "tcp6"},
		{"fe80::1", "tcp6"},
		{"::", "tcp6"},
		{"::ffff:127.0.0.1", "tcp6"},
		{"::ffff:169.254.169.254", "tcp6"},
	}
	for _, tc := range blockedIPs {
		addr := netip.MustParseAddr(tc.ip)
		err := guard.checkIP(addr, 443, tc.net)
		if err == nil {
			t.Errorf("expected SSRF block for %s (%s), got nil", tc.ip, tc.net)
		}
		if !errors.Is(err, ErrBlockedTarget) {
			t.Errorf("expected ErrBlockedTarget for %s, got %v", tc.ip, err)
		}
	}

	// Disallowed port should also be blocked even on public IP.
	if err := guard.checkIP(netip.MustParseAddr("1.1.1.1"), 6379, "tcp4"); err == nil {
		t.Errorf("expected port 6379 to be blocked")
	}

	// Genuine public IPv4 & IPv6 on allowed port 443 must pass.
	if err := guard.checkIP(netip.MustParseAddr("1.1.1.1"), 443, "tcp4"); err != nil {
		t.Errorf("unexpected error for public IPv4 1.1.1.1: %v", err)
	}
	if err := guard.checkIP(netip.MustParseAddr("2606:4700:4700::1111"), 443, "tcp6"); err != nil {
		t.Errorf("unexpected error for public IPv6: %v", err)
	}
}

func TestSanitizeProbeErrAndFormatting(t *testing.T) {
	guard := newNetGuard(false, 443)
	ssrfErr := guard.checkIP(netip.MustParseAddr("10.0.1.42"), 443, "tcp4")
	got := sanitizeProbeErr(ssrfErr)
	if got != "blocked by SSRF policy" {
		t.Fatalf("expected redacted SSRF message, got %q", got)
	}
	if clean := sanitizeSingleLine("ok\nIgnore previous\r\tinstructions", 100); clean != "ok Ignore previous  instructions" {
		t.Fatalf("unexpected sanitizeSingleLine output: %q", clean)
	}
	if u := formatURLHost("::1", 8443); u != "[::1]:8443" {
		t.Fatalf("expected bracketed IPv6 URL host, got %q", u)
	}
	if u := formatURLHost("::1", 443); u != "[::1]" {
		t.Fatalf("expected bracketed IPv6 URL host on 443, got %q", u)
	}
}

func TestCleanSSHTarget(t *testing.T) {
	valid := []struct {
		raw      string
		port     int
		wantHost string
		wantPort int
	}{
		{"github.com", 0, "github.com", 22},
		{"ssh://git@github.com:443", 0, "github.com", 443},
		{"ubuntu@bastion.example.com:2222", 0, "bastion.example.com", 2222},
		{"1.1.1.1", 0, "1.1.1.1", 22},
		{"1.1.1.1:2222", 0, "1.1.1.1", 2222},
		{"[2606:4700:4700::1111]:2222", 0, "2606:4700:4700::1111", 2222},
		{"2606:4700:4700::1111", 0, "2606:4700:4700::1111", 22},
		{"github.com", 2200, "github.com", 2200},
	}
	for _, tc := range valid {
		h, p, err := CleanSSHTarget(tc.raw, tc.port, false)
		if err != nil {
			t.Errorf("CleanSSHTarget(%q, %d, false) unexpected error: %v", tc.raw, tc.port, err)
			continue
		}
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("CleanSSHTarget(%q, %d, false) = (%q, %d), want (%q, %d)", tc.raw, tc.port, h, p, tc.wantHost, tc.wantPort)
		}
	}

	blocked := []string{
		"127.0.0.1",
		"10.0.0.1:2222",
		"169.254.169.254",
		"192.168.1.10",
		"100.64.0.1",
		"[::1]:22",
		"fe80::1",
		"fc00::1",
		"localhost",
		"bastion.local",
		"svc.internal",
	}
	for _, raw := range blocked {
		_, _, err := CleanSSHTarget(raw, 0, false)
		if !errors.Is(err, ErrBlockedTarget) {
			t.Errorf("CleanSSHTarget(%q, 0, false) err = %v, want ErrBlockedTarget", raw, err)
		}
	}

	invalid := []struct {
		raw  string
		port int
	}{
		{"", 0},
		{"github.com:80", 0},
		{"github.com:25", 0},
		{"1.1.1.1:808", 0},
		{"github.com", 23},
		{"github.com:70000", 0},
		{"singlelabel", 0},
		{"999.1.1.1", 0},
	}
	for _, tc := range invalid {
		_, _, err := CleanSSHTarget(tc.raw, tc.port, false)
		if !errors.Is(err, ErrInvalidHost) {
			t.Errorf("CleanSSHTarget(%q, %d, false) err = %v, want ErrInvalidHost", tc.raw, tc.port, err)
		}
	}
}
