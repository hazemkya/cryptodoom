package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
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
		{[]string{"check", "example.com", "--bogus"}, "flag provided but not defined"},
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

	code, stdout, _ = runCLI(t, "check", "--allow-private", "--no-http3", "--no-oidc", addr)
	if code != 0 || !strings.Contains(stdout, "Key exchange:     TLSv1.3 X25519MLKEM768") || !strings.Contains(stdout, "grade ") {
		t.Fatalf("text output: exit %d\n%s", code, stdout)
	}
}
