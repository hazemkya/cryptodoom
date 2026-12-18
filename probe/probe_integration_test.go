package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func generateTestCertChain(t *testing.T, caCurve elliptic.Curve, leafCurve elliptic.Curve) (tls.Certificate, []*x509.Certificate) {
	t.Helper()
	now := time.Now()
	return generateTestCertChainValid(t, caCurve, leafCurve, now.Add(-time.Hour), now.Add(45*24*time.Hour))
}

// generateTestCertChainValid issues a localhost leaf valid from leafNotBefore to leafNotAfter
// under a self-signed test CA that covers that whole window.
func generateTestCertChainValid(t *testing.T, caCurve elliptic.Curve, leafCurve elliptic.Curve, leafNotBefore, leafNotAfter time.Time) (tls.Certificate, []*x509.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(caCurve, rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             leafNotBefore.Add(-time.Hour),
		NotAfter:              leafNotAfter.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(leafCurve, rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    leafNotBefore,
		NotAfter:     leafNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}, []*x509.Certificate{leafCert, caCert}
}

func startMockTLSServer(t *testing.T, cfg *tls.Config) (int, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port, func() { _ = ln.Close() }
}

func TestProbeLocalMockTLSServers(t *testing.T) {
	p384Cert, p384Chain := generateTestCertChain(t, elliptic.P384(), elliptic.P384())
	_, p256CAChain := generateTestCertChain(t, elliptic.P256(), elliptic.P256())

	// Direct certificate audit checks: P-256 CA vs P-384 CA vs Go 1.27 ML-DSA-65 cert!
	p256Audit := auditCertificateChain(p256CAChain, "localhost", time.Now(), nil)
	if !p256Audit.HasP256CA || !p256Audit.ChromeP256CutoffRisk {
		t.Fatalf("expected P-256 CA detection, got %+v", p256Audit)
	}
	p384Audit := auditCertificateChain(p384Chain, "localhost", time.Now(), nil)
	if p384Audit.HasP256CA {
		t.Fatalf("unexpected P-256 CA flag on P-384 chain")
	}

	// Verify Go 1.27 native ML-DSA-65 certificate detection.
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA65): %v", err)
	}
	mlTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "pq.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(14 * 24 * time.Hour),
		IsCA:         true,
	}
	mlDER, err := x509.CreateCertificate(rand.Reader, mlTmpl, mlTmpl, mlPriv.Public(), mlPriv)
	if err != nil {
		t.Fatalf("create ML-DSA-65 cert: %v", err)
	}
	mlCert, err := x509.ParseCertificate(mlDER)
	if err != nil {
		t.Fatalf("parse ML-DSA-65 cert: %v", err)
	}
	if summary := summarizeCert(mlCert, "root"); !summary.IsPQ || summary.SignatureAlgorithm != "ML-DSA-65" {
		t.Fatalf("expected ML-DSA-65 issuer signature, got %+v", summary)
	}

	noAux := false

	t.Run("Unpinned Go 1.27 PQ server with classical fallback", func(t *testing.T) {
		port, stop := startMockTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{p384Cert},
			MinVersion:   tls.VersionTLS12,
		})
		defer stop()

		rep, err := Check(context.Background(), Request{
			Host:          "127.0.0.1",
			Port:          port,
			AllowPrivate:  true,
			IncludeMX:     &noAux,
			IncludeHTTP3:  &noAux,
			IncludeOIDC:   &noAux,
			IncludeDNSSEC: &noAux,
		})
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if !rep.TLS.Reachable || !rep.TLS.IsBrowserDefaultPQ || rep.TLS.NegotiatedGroup != "X25519MLKEM768" {
			t.Fatalf("expected X25519MLKEM768, got %+v", rep.TLS)
		}
		if !rep.TLS.ClassicalTLS13FallbackOK || !rep.TLS.ClassicalTLS12OK {
			t.Fatalf("expected both TLS 1.3 and TLS 1.2 classical fallback OK, got 1.3=%v 1.2=%v", rep.TLS.ClassicalTLS13FallbackOK, rep.TLS.ClassicalTLS12OK)
		}
		for _, f := range []*TLSAlgorithms{rep.TLS.ClassicalTLS13Fallback, rep.TLS.ClassicalTLS12} {
			if f == nil || f.NegotiatedGroup == "" || f.CipherSuite == "" {
				t.Fatalf("lost negotiated fallback evidence: %+v", f)
			}
		}
		for _, g := range rep.TLS.SupportedPQGroups {
			if g.Supported && g.CipherSuite == "" {
				t.Fatalf("missing optional cipher: %+v", g)
			}
		}
		if rep.TLS.TLS10Accepted || rep.TLS.TLS11Accepted || rep.TLS.StaticRSAAccepted {
			t.Fatalf("unexpected legacy acceptance: tls10=%v tls11=%v staticRSA=%v", rep.TLS.TLS10Accepted, rep.TLS.TLS11Accepted, rep.TLS.StaticRSAAccepted)
		}
	})

	t.Run("PQ-only server caught for broken classical fallback", func(t *testing.T) {
		port, stop := startMockTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{p384Cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		defer stop()

		rep, err := Check(context.Background(), Request{
			Host:          "127.0.0.1",
			Port:          port,
			AllowPrivate:  true,
			IncludeMX:     &noAux,
			IncludeHTTP3:  &noAux,
			IncludeOIDC:   &noAux,
			IncludeDNSSEC: &noAux,
		})
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if !rep.TLS.IsBrowserDefaultPQ {
			t.Fatalf("expected X25519MLKEM768, got %+v", rep.TLS)
		}
		if rep.TLS.ClassicalTLS13FallbackOK {
			t.Fatalf("expected broken classical fallback to be caught, but ClassicalTLS13FallbackOK was true")
		}
	})

	t.Run("FIPS SecP384r1MLKEM1024-only server detected accurately", func(t *testing.T) {
		port, stop := startMockTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{p384Cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},
		})
		defer stop()

		rep, err := Check(context.Background(), Request{
			Host:          "127.0.0.1",
			Port:          port,
			AllowPrivate:  true,
			IncludeMX:     &noAux,
			IncludeHTTP3:  &noAux,
			IncludeOIDC:   &noAux,
			IncludeDNSSEC: &noAux,
		})
		if err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if !rep.TLS.IsPQHybrid || rep.TLS.NegotiatedGroup != "SecP384r1MLKEM1024" {
			t.Fatalf("expected SecP384r1MLKEM1024 hybrid detection, got %+v", rep.TLS)
		}
	})
}

func TestProbeLocalMockSSHServer(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}

	serverCfg := &ssh.ServerConfig{
		NoClientAuth: false,
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	serverCfg.AddHostKey(signer)
	serverCfg.KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _, _, _ = ssh.NewServerConn(conn, serverCfg)
			}(c)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	guard := newNetGuard(true)
	res := probeSSH(context.Background(), guard, "127.0.0.1", port)
	if !res.Reachable || !res.IsPQKEX || res.NegotiatedKEX != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("expected real mlkem768x25519-sha256 SSH handshake, got %+v", res)
	}
	if !res.ClassicalFallbackOK {
		t.Fatalf("expected classical SSH fallback OK, got %+v", res)
	}
	if res.HostKeyAlgorithm != ssh.KeyAlgoED25519 {
		t.Fatalf("expected host key ssh-ed25519, got %q", res.HostKeyAlgorithm)
	}
	if len(res.AdvertisedKEX) == 0 {
		t.Fatalf("expected kexTapConn to capture server advertised KEX algorithms")
	}

	// Standalone CheckSSH must score the mock RFC 10042 ML-KEM SSH server cleanly as Grade A (96/100).
	rep, err := CheckSSH(context.Background(), Request{
		Mode:         "ssh",
		Host:         "127.0.0.1",
		Port:         port,
		AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("CheckSSH failed: %v", err)
	}
	if rep.Mode != "ssh" || rep.Port != port {
		t.Fatalf("expected mode=ssh port=%d, got mode=%q port=%d", port, rep.Mode, rep.Port)
	}
	if rep.Grade != "A" || rep.Score != 96 || rep.Tone != "pass" {
		t.Fatalf("expected Grade A (96/100, pass), got Grade %s (%d/100, %s): %+v", rep.Grade, rep.Score, rep.Tone, rep.Findings)
	}
	requireNCA(t, rep, "SSH key exchange", review, fail)
	requireNCA(t, rep, "SSH host key", fail, fail)
	if f := rep.SSH.ClassicalFallback; f == nil || f.NegotiatedKEX == "" || f.ReadCipher == "" || f.WriteCipher == "" {
		t.Fatalf("incomplete SSH fallback evidence: %+v", f)
	}
	requireNCA(t, rep, "SSH fallback host key", fail, fail)
	if rep.SSH.ReadCipher == "" || rep.SSH.WriteCipher == "" || rep.ComplianceProfiles["nca_moderate"].Status != "action_required" {
		t.Fatal("missing NCA evidence alongside general SSH readiness")
	}
	if rep.Breakdown.TrafficEncryption.Label != "Key exchange" || rep.Breakdown.CertificateChain.Label != "Host keys and hygiene" {
		t.Fatalf("unexpected SSH breakdown labels: %+v", rep.Breakdown)
	}
	if len(rep.OpenSSLVerifyCommands) < 2 {
		t.Fatalf("expected OpenSSH verification commands, got %+v", rep.OpenSSLVerifyCommands)
	}
}

func TestP256CACutoffUsesLeafExpiry(t *testing.T) {
	issued := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name         string
		leafNotAfter time.Time
		want         string
		wantGrade    string
	}{
		{"expires before the cutoff", time.Date(2027, time.February, 1, 0, 0, 0, 0, time.UTC), P256CutoffRenewal, "B"},
		{"expires one second before the cutoff", p256CACutoff.Add(-time.Second), P256CutoffRenewal, "B"},
		{"expires exactly at the cutoff", p256CACutoff, P256CutoffBreaks, "F"},
		{"outlives the cutoff", issued.Add(200 * 24 * time.Hour), P256CutoffBreaks, "F"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, chain := generateTestCertChainValid(t, elliptic.P256(), elliptic.P256(), issued, tc.leafNotAfter)
			audit := auditCertificateChain(chain, "localhost", issued.Add(24*time.Hour), nil)
			if !audit.HasP256CA || audit.P256Cutoff != tc.want {
				t.Fatalf("got has_p256_ca=%v p256_cutoff=%q, want true %q", audit.HasP256CA, audit.P256Cutoff, tc.want)
			}

			// Score the real audit. The test CA is not in the system roots, so treat the
			// chain as trusted: this test is about the cutoff, not chain building.
			audit.Verified = true
			audit.MeetsMar2027SC081 = true
			r := &Report{
				Host: "localhost",
				Port: 443,
				TLS: TLSResult{
					Reachable:                true,
					Protocol:                 "TLSv1.3",
					NegotiatedGroup:          "X25519MLKEM768",
					IsPQHybrid:               true,
					IsBrowserDefaultPQ:       true,
					PQCLevel:                 "hybrid_mlkem768",
					ClassicalTLS13FallbackOK: true,
				},
				Certificates: audit,
			}
			scoreReport(r)
			if r.Grade != tc.wantGrade || (tc.want == P256CutoffRenewal && !strings.Contains(r.Breakdown.CertificateChain.Detail, tc.leafNotAfter.Format("2 January 2006"))) {
				t.Fatalf("got grade=%s cert detail=%q, want %s", r.Grade, r.Breakdown.CertificateChain.Detail, tc.wantGrade)
			}
		})
	}

	_, p384Chain := generateTestCertChainValid(t, elliptic.P384(), elliptic.P256(), issued, issued.Add(200*24*time.Hour))
	if got := auditCertificateChain(p384Chain, "localhost", issued.Add(24*time.Hour), nil).P256Cutoff; got != P256CutoffNone {
		t.Fatalf("P-384 CA chain: got p256_cutoff=%q, want %q", got, P256CutoffNone)
	}
}
