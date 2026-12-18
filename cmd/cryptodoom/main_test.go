package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazemkya/cryptodoom/probe"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestBannerOnlySSHText(t *testing.T) {
	var out bytes.Buffer
	writeText(&out, &probe.Report{Mode: "ssh", StatusLabel: "Incomplete", SSH: &probe.SSHResult{Reachable: true, Banner: "SSH-2.0-sample"}})
	if !strings.Contains(out.String(), "key exchange incomplete") || strings.Contains(out.String(), "grade") || strings.Contains(out.String(), "fallback=false") {
		t.Fatal(out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, "Usage:"},
		{[]string{"scan", "example.com"}, `unknown command "scan"`},
		{[]string{"check"}, "missing target"},
		{[]string{"check", "a.example", "b.example"}, "expected one target"},
		{[]string{"check", "example.com", "--port", "8443"}, "needs --allow-private"},
		{[]string{"check", "example.com:8443"}, "needs --allow-private"},
		{[]string{"check", "example.com", "--private-ca", "roots.pem"}, "--private-ca needs --allow-private"},
		{[]string{"check", "example.com", "--bogus"}, "flag provided but not defined"},
		{[]string{"ssh", "example.com", "--nca", "basic"}, "--nca expects"},
	}
	for _, c := range cases {
		code, _, stderr := runCLI(t, c.args...)
		if code != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("run(%q) = %d, stderr %q; want 2 containing %q", c.args, code, stderr, c.want)
		}
	}
}

func TestPrivateTargetsNeedAllowPrivate(t *testing.T) {
	for _, args := range [][]string{{"check", "localhost"}, {"check", "127.0.0.1"}, {"ssh", "10.0.0.5"}} {
		code, _, stderr := runCLI(t, args...)
		if code != 1 || !strings.Contains(stderr, "--allow-private") {
			t.Errorf("run(%q) = %d, stderr %q; want 1 with an --allow-private hint", args, code, stderr)
		}
	}
}

func TestCheckLocalTLSServer(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.Listener.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.StartTLS()
	defer srv.Close()
	addr := ln.Addr().String()

	// Flags after the target, port taken from host:port, as the docs show.
	code, stdout, stderr := runCLI(t, "check", addr, "--allow-private", "--no-http3", "--no-oidc", "--json")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var rep probe.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("output is not a JSON report: %v\n%s", err, stdout)
	}
	if !rep.TLS.Reachable || rep.TLS.NegotiatedGroup != "X25519MLKEM768" || rep.Port != ln.Addr().(*net.TCPAddr).Port {
		t.Fatalf("unexpected report: port=%d tls=%+v", rep.Port, rep.TLS)
	}
	if rep.HTTP3 != nil || rep.OIDC != nil {
		t.Fatalf("--no-http3/--no-oidc ignored: http3=%+v oidc=%+v", rep.HTTP3, rep.OIDC)
	}

	if rep.NCA != nil || rep.Certificates.Verified || !strings.Contains(rep.Scope, "MX and DNSSEC skipped") {
		t.Fatal(rep.Scope)
	}
	roots := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "check", addr, "--allow-private", "--private-ca", roots, "--no-http3", "--no-oidc", "--json")
	var private probe.Report
	if code != 0 || json.Unmarshal([]byte(stdout), &private) != nil || !private.Certificates.Verified || !private.Certificates.PrivatePKI || private.Grade == "F" {
		t.Fatal(stderr, stdout)
	}
	code, stdout, stderr = runCLI(t, "check", addr, "--allow-private", "--no-http3", "--no-oidc", "--nca", "advanced", "--json")
	var view struct {
		Target string              `json:"nca_target"`
		NCA    probe.NCAAssessment `json:"nca"`
	}
	if code != 0 || json.Unmarshal([]byte(stdout), &view) != nil || view.Target != "advanced" ||
		len(view.NCA.Checks) == 0 || len(view.NCA.Groups) == 0 || strings.Contains(stdout, "fix_goal") {
		t.Fatalf("NCA view: exit %d, stderr %q, %s", code, stderr, stdout)
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil || rep.NCA == nil {
		t.Fatal("missing NCA certificate evidence")
	}
	var text bytes.Buffer
	writeNCA(&text, &rep, "both", false)
	if !strings.Contains(text.String(), "moderate fail / advanced fail") || strings.Contains(text.String(), "  grade "+rep.Grade+" (") ||
		strings.Count(text.String(), "TLS cipher suites — TLS operator") != 1 {
		t.Fatal(text.String())
	}

	code, stdout, _ = runCLI(t, "check", "--allow-private", "--no-http3", "--no-oidc", addr)
	if code != 0 || !strings.Contains(stdout, "Key exchange:     TLSv1.3 X25519MLKEM768") || !strings.Contains(stdout, "grade ") {
		t.Fatalf("text output: exit %d\n%s", code, stdout)
	}
}
