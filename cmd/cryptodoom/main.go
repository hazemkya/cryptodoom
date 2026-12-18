// Command cryptodoom runs the cryptodoom post-quantum readiness probe locally,
// with the same engine as the hosted checker, so it can reach private origins,
// internal services, and SSH hosts the hosted checker refuses to scan.
//
//	cryptodoom check <host> [--allow-private] [--port N] [--ssh] [--no-mx] [--no-http3] [--no-oidc] [--no-dnssec] [--timeout D] [--json]
//	cryptodoom ssh <target> [--allow-private] [--port N] [--timeout D] [--json]
//
// Exit status: 0 when the check completed (whatever the grade), 1 when the
// target was invalid, blocked, or the probe failed, 2 on usage errors.
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"

	"github.com/hazemkya/cryptodoom/probe"
)

const usage = `Usage:
  cryptodoom check <host> [flags]   TLS, certificates, HTTP/3, email MX, OIDC, DNSSEC (and SSH with --ssh)
  cryptodoom ssh <target> [flags]   standalone SSH key exchange and host keys (target may be host:port)

Flags may come before or after the host. Run "cryptodoom <command> -h" for flags.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	if cmd != "check" && cmd != "ssh" {
		if cmd == "-h" || cmd == "--help" || cmd == "help" {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}

	fs := flag.NewFlagSet("cryptodoom "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	allowPrivate := fs.Bool("allow-private", false, "allow private, loopback and internal targets, IP literals, and any port")
	port := fs.Int("port", 0, "port to check (default 443 for check, 22 for ssh; check needs --allow-private for ports other than 443)")
	timeout := fs.Duration("timeout", 0, "overall probe budget (default 14s)")
	asJSON := fs.Bool("json", false, "print the selected assessment as JSON")
	nca := fs.String("nca", "", "show Saudi NCS-2:2026 evidence for moderate, advanced or both")
	var withSSH, noMX, noHTTP3, noOIDC, noDNSSEC *bool
	var privateCA string
	if cmd == "check" {
		fs.StringVar(&privateCA, "private-ca", "", "PEM roots for primary TLS with --allow-private. Replaces system roots and excludes public browser deadlines. Private access skips MX and DNSSEC.")
		withSSH = fs.Bool("ssh", false, "also check SSH key exchange on port 22 of the same host")
		noMX = fs.Bool("no-mx", false, "skip email MX STARTTLS checks")
		noHTTP3 = fs.Bool("no-http3", false, "skip the HTTP/3 (QUIC) check")
		noOIDC = fs.Bool("no-oidc", false, "skip OIDC discovery and JWKS checks")
		noDNSSEC = fs.Bool("no-dnssec", false, "skip DNSSEC checks")
	}

	target, err := parseInterspersed(fs, rest)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}

	if *nca != "" && *nca != "moderate" && *nca != "advanced" && *nca != "both" {
		fmt.Fprintln(stderr, "--nca expects moderate, advanced or both")
		return 2
	}
	req := probe.Request{Host: target, Port: *port, AllowPrivate: *allowPrivate, Timeout: *timeout}
	var report *probe.Report
	if cmd == "ssh" {
		req.Mode = "ssh"
		report, err = probe.CheckSSH(ctx, req)
	} else {
		if req.Port == 0 {
			req.Port = portFromTarget(target)
		}
		if req.Port != 0 && req.Port != 443 && !req.AllowPrivate {
			fmt.Fprintf(stderr, "port %d needs --allow-private (public checks use port 443)\n", req.Port)
			return 2
		}
		if privateCA != "" {
			if !req.AllowPrivate {
				fmt.Fprintln(stderr, "--private-ca needs --allow-private")
				return 2
			}
			pem, err := os.ReadFile(privateCA)
			req.PrivateRoots = x509.NewCertPool()
			if err != nil || !req.PrivateRoots.AppendCertsFromPEM(pem) {
				fmt.Fprintln(stderr, "could not read a certificate from --private-ca")
				return 2
			}
		}
		req.IncludeSSH = *withSSH
		req.IncludeMX = enabled(!*noMX)
		req.IncludeHTTP3 = enabled(!*noHTTP3)
		req.IncludeOIDC = enabled(!*noOIDC)
		req.IncludeDNSSEC = enabled(!*noDNSSEC)
		report, err = probe.Check(ctx, req)
	}
	if err != nil {
		fmt.Fprintf(stderr, "cryptodoom: %v\n", err)
		if (errors.Is(err, probe.ErrBlockedTarget) || errors.Is(err, probe.ErrInvalidHost)) && !*allowPrivate {
			fmt.Fprintln(stderr, "If this is a private, internal, or loopback target, add --allow-private.")
		}
		return 1
	}

	if *nca != "" {
		return writeNCA(stdout, report, *nca, *asJSON)
	}
	if *asJSON {
		report.NCA = nil
		delete(report.ComplianceProfiles, "nca_moderate")
		delete(report.ComplianceProfiles, "nca_advanced")
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "cryptodoom: %v\n", err)
			return 1
		}
		return 0
	}
	writeText(stdout, report)
	return 0
}

func writeNCA(w io.Writer, r *probe.Report, target string, asJSON bool) int {
	if asJSON {
		mode := r.Mode
		if mode == "" {
			mode = "web"
		}
		view := map[string]any{
			"schema_version": r.SchemaVersion, "mode": mode, "host": r.Host, "port": r.Port,
			"checked_at": r.CheckedAt, "nca_target": target, "nca": r.NCA,
			"compliance_profiles": map[string]probe.ComplianceVerdict{
				"nca_moderate": r.ComplianceProfiles["nca_moderate"],
				"nca_advanced": r.ComplianceProfiles["nca_advanced"],
			},
		}
		if mode != "ssh" {
			view["certificates"] = r.Certificates
			view["tls"] = r.TLS
		}
		if r.SSH != nil {
			view["ssh"] = r.SSH
		}
		if len(r.OpenSSLVerifyCommands) > 0 {
			view["openssl_verify_commands"] = r.OpenSSLVerifyCommands[:1]
		}
		if json.NewEncoder(w).Encode(view) != nil {
			return 1
		}
		return 0
	}
	fmt.Fprintf(w, "%s  %s  Checker rules v%d  %s\n%s\n", net.JoinHostPort(r.Host, strconv.Itoa(r.Port)), r.NCA.Edition, r.NCA.Revision, r.CheckedAt, r.NCA.Scope)
	for _, level := range []string{"moderate", "advanced"} {
		if target == "both" || target == level {
			fmt.Fprintf(w, "%s — %s\n", level, r.ComplianceProfiles["nca_"+level].Summary)
		}
	}
	for _, group := range r.NCA.Groups {
		fmt.Fprintf(w, "\n%s — %s\n", group.Issue, group.Owner)
		var actions []string
		for _, index := range group.Checks {
			c := r.NCA.Checks[index]
			state := c.Moderate
			if target == "advanced" {
				state = c.Advanced
			} else if target == "both" {
				state = "moderate " + c.Moderate + " / advanced " + c.Advanced
			}
			fmt.Fprintf(w, "  [%s] clause %s %s — %s\n", state, c.Clause, c.Item, c.Observed)
			if !slices.Contains(actions, c.Action) {
				actions = append(actions, c.Action)
			}
		}
		fmt.Fprintln(w, " ", strings.Join(actions, " "))
	}
	fmt.Fprintln(w, "\nhttps://cryptodoom.hazem.sa/guides/nca.md")
	return 0
}

// parseInterspersed parses flags that may appear before or after the single
// positional target, which the standard flag package does not allow.
func parseInterspersed(fs *flag.FlagSet, args []string) (string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	switch len(positional) {
	case 0:
		return "", fmt.Errorf("missing target\n\n%s", usage)
	case 1:
		return positional[0], nil
	default:
		return "", fmt.Errorf("expected one target, got %q", positional)
	}
}

// portFromTarget returns the port in host:port or [ipv6]:port, or 0.
func portFromTarget(target string) int {
	s := target
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.Count(s, ":") > 1 && !strings.HasPrefix(s, "[") {
		return 0 // bare IPv6 literal
	}
	_, p, err := net.SplitHostPort(s)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return 0
	}
	return n
}

func enabled(b bool) *bool { return &b }

func writeText(w io.Writer, r *probe.Report) {
	fmt.Fprintf(w, "%s  ", net.JoinHostPort(r.Host, strconv.Itoa(r.Port)))
	if r.Grade != "" {
		fmt.Fprintf(w, "grade %s (%d/100)  ", r.Grade, r.Score)
	}
	fmt.Fprintln(w, r.StatusLabel)
	fmt.Fprintf(w, "%s\n\n", r.Verdict)

	if r.Scope != "" {
		fmt.Fprintln(w, r.Scope)
	}
	if r.Mode == "ssh" {
		writeSSH(w, r.SSH)
	} else {
		writeTLS(w, r)
		if r.SSH != nil && r.SSH.Checked {
			writeSSH(w, r.SSH)
		}
	}

	if len(r.Findings) > 0 {
		fmt.Fprintln(w, "\nFindings:")
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  [%s] %s\n", strings.ToUpper(f.Label), f.Title)
		}
	}
	if r.FixGoal != "" {
		fmt.Fprintf(w, "\nNext: %s\n", r.FixGoal)
	}
}

func writeTLS(w io.Writer, r *probe.Report) {
	t := r.TLS
	if !t.Reachable {
		fmt.Fprintf(w, "TLS:              unreachable (%s)\n", t.Error)
		return
	}
	timedOut := map[string]bool{}
	for _, id := range t.InconclusiveChecks {
		timedOut[id] = true
	}
	state := func(id string, yes bool, yesText, noText string) string {
		switch {
		case timedOut[id]:
			return "unknown (timed out)"
		case yes:
			return yesText
		default:
			return noText
		}
	}
	fmt.Fprintf(w, "Key exchange:     %s %s (%s)\n", t.Protocol, orNone(t.NegotiatedGroup), t.PQCLevel)
	fallback := state(probe.CheckClassicalTLS13Fallback, t.ClassicalTLS13FallbackOK, "ok", "FAILED")
	if t.Protocol == "TLSv1.2" && !t.ClassicalTLS13FallbackOK && !timedOut[probe.CheckClassicalTLS13Fallback] {
		fallback = "N/A (TLS 1.2 negotiated)"
	}
	fmt.Fprintf(w, "Classical TLS1.3: %s\n", fallback)
	fmt.Fprintf(w, "Legacy:           TLS1.0 %s, TLS1.1 %s, static RSA %s\n",
		state(probe.CheckTLS10, t.TLS10Accepted, "ACCEPTED", "off"),
		state(probe.CheckTLS11, t.TLS11Accepted, "ACCEPTED", "off"),
		state(probe.CheckStaticRSA, t.StaticRSAAccepted, "ACCEPTED", "off"))
	if t.MiddleboxMTUDrop {
		fmt.Fprintln(w, "Large ClientHello did not complete (cause unconfirmed)")
	}
	if c := r.Certificates.Leaf; c != nil {
		fmt.Fprintf(w, "Certificate:      %s leaf, %d-day lifetime, verified=%t\n", c.KeyDescription(), c.LifetimeDays, r.Certificates.Verified)
	}
	if t.EdgeProvider != "" {
		fmt.Fprintf(w, "Edge:             %s (origin not checked)\n", t.EdgeProvider)
	}
	if len(t.InconclusiveChecks) > 0 {
		fmt.Fprintf(w, "Not confirmed:    %s (timed out, not scored)\n", strings.Join(t.InconclusiveChecks, ", "))
	}
}

func writeSSH(w io.Writer, s *probe.SSHResult) {
	if s == nil || !s.Reachable {
		msg := "unreachable"
		if s != nil && s.Error != "" {
			msg += " (" + s.Error + ")"
		}
		fmt.Fprintf(w, "SSH:              %s\n", msg)
		return
	}
	if s.NegotiatedKEX == "" {
		fmt.Fprintln(w, "SSH:              key exchange incomplete")
		return
	}
	fallback := strconv.FormatBool(s.ClassicalFallbackOK)
	if s.ClassicalFallbackInconclusive {
		fallback = "unconfirmed"
	}
	fmt.Fprintf(w, "SSH key exchange: %s (pq=%t, classical fallback=%s)\n", s.NegotiatedKEX, s.IsPQKEX, fallback)
	fmt.Fprintf(w, "SSH host key:     %s\n", orNone(s.HostKeyAlgorithm))
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
