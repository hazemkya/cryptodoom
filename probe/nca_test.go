package probe

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func requireNCA(t *testing.T, r *Report, item, moderate, advanced string) {
	t.Helper()
	for _, c := range r.NCA.Checks {
		if c.Item == item {
			if c.Moderate != moderate || c.Advanced != advanced || c.Clause == "" || c.Action == "" {
				t.Errorf("%s expected %s/%s, got %+v", item, moderate, advanced, c)
			}
			return
		}
	}
	t.Errorf("missing %s", item)
}

func TestNCATargetState(t *testing.T) {
	for _, tc := range []struct{ version, suite, m, a string }{
		{"TLSv1.3", "TLS_AES_128_GCM_SHA256", pass, fail},
		{"TLSv1.3", "TLS_AES_256_GCM_SHA384", pass, pass},
		{"TLSv1.3", "TLS_CHACHA20_POLY1305_SHA256", pass, pass},
		{"TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", review, fail},
		{"TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", review, review},
		{"TLSv1.2", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", fail, fail},
		{"TLSv1.3", "", unknown, unknown},
	} {
		r := hybridTLSReport()
		r.TLS.Protocol, r.TLS.CipherSuite, r.TLS.NegotiatedGroup = tc.version, tc.suite, "SecP384r1MLKEM1024"
		r.CheckedAt = "2026-12-17T00:00:00Z"
		scoreReport(r)
		grade, score := r.Grade, r.Score
		assessNCA(r)
		requireNCA(t, r, "TLS suite", tc.m, tc.a)
		requireNCA(t, r, "TLS group", pass, review)
		requireNCA(t, r, "Owner evidence", missing, missing)
		if grade != r.Grade || score != r.Score {
			t.Fatal("NCA rewrote readiness")
		}
		before := r.NCA
		r.CheckedAt = "2040-01-01T00:00:00Z"
		assessNCA(r)
		if !reflect.DeepEqual(before, r.NCA) {
			t.Fatal("transition date changed technical findings")
		}
	}
}

func TestNCAPartialAndConflictingEvidence(t *testing.T) {
	r := hybridTLSReport()
	r.TLS.NegotiatedGroup = "SecP384r1MLKEM1024"
	r.TLS.SupportedPQGroups = []GroupProbe{{Name: "X25519MLKEM768", Supported: true, CipherSuite: "TLS_AES_128_GCM_SHA256"}, {Name: "MLKEM1024", Inconclusive: true}}
	r.TLS.IPResults = []IPProbeResult{{IP: "192.0.2.1", Primary: true}, {IP: "192.0.2.2"}, {IP: "192.0.2.3", Protocol: "TLSv1.3", NegotiatedGroup: "MLKEM1024"}}
	r.TLS.InconclusiveChecks = []string{CheckTLS11}
	r.HTTP3 = &HTTP3Result{Advertised: true, Reachable: true, ClassicalFallbackOK: true, NegotiatedGroup: "SecP384r1MLKEM1024", ClassicalFallback: &TLSAlgorithms{"TLS_AES_128_GCM_SHA256", "P-256"}}
	r.EmailMX = &MXResult{Hosts: []MXHostResult{{Host: "mail", HasP256CA: true, Protocol: "TLSv1.3", NegotiatedGroup: "SecP256r1MLKEM768"}}}
	r.DNSSEC = &DNSSECResult{Checked: true, Signed: true}
	r.OIDC = &OIDCResult{Discovered: true, HasPQJWK: true, KeyAlgorithms: []string{"ML-DSA-65 (AKP)"}}
	assessNCA(r)
	requireNCA(t, r, "TLS 192.0.2.1 group", pass, review)
	requireNCA(t, r, "TLS optional X25519MLKEM768 group", fail, fail)
	requireNCA(t, r, "TLS optional X25519MLKEM768 suite", pass, fail)
	requireNCA(t, r, "TLS 192.0.2.2", unknown, unknown)
	requireNCA(t, r, "TLS 192.0.2.3 group", fail, fail)
	requireNCA(t, r, "TLS evidence", unknown, unknown)
	requireNCA(t, r, "HTTP/3 fallback group", fail, fail)
	requireNCA(t, r, "HTTP/3 fallback suite", pass, fail)
	requireNCA(t, r, "MX mail CA", fail, fail)
	requireNCA(t, r, "MX mail group", fail, fail)
	requireNCA(t, r, "DNSSEC", review, review)
	requireNCA(t, r, "OIDC", review, review)
	if r.ComplianceProfiles["nca_moderate"].Status != "action_required" {
		t.Fatal("partial evidence hid confirmed failure")
	}
	empty := &Report{}
	assessNCA(empty)
	requireNCA(t, empty, "TLS and certificates", unknown, unknown)
	if empty.ComplianceProfiles["nca_advanced"].Status != "incomplete" {
		t.Fatal("no evidence")
	}
}

func TestNCAFallbackIsSeparateFromDefault(t *testing.T) {
	r := hybridTLSReport()
	r.TLS.NegotiatedGroup = "SecP384r1MLKEM1024"
	r.TLS.CipherSuite = "TLS_AES_256_GCM_SHA384"
	r.TLS.ClassicalTLS13Fallback = &TLSAlgorithms{"TLS_AES_128_GCM_SHA256", "X25519"}
	r.TLS.ClassicalTLS12OK = true
	r.TLS.ClassicalTLS12 = &TLSAlgorithms{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "P-384"}
	assessNCA(r)
	requireNCA(t, r, "TLS group", pass, review)
	requireNCA(t, r, "TLS suite", pass, pass)
	requireNCA(t, r, "TLS 1.3 fallback group", fail, fail)
	requireNCA(t, r, "TLS 1.3 fallback suite", pass, fail)
	requireNCA(t, r, "TLS 1.2 fallback group", review, review)
	if r.ComplianceProfiles["nca_moderate"].Status != "action_required" {
		t.Fatal("the passing primary obscured a rejected fallback group")
	}
	r.TLS = TLSResult{Reachable: true, UsedClassicalFallback: true, Protocol: "TLSv1.2",
		CipherSuite: r.TLS.ClassicalTLS12.CipherSuite, NegotiatedGroup: "P-384", ClassicalTLS12: r.TLS.ClassicalTLS12, ClassicalTLS12OK: true,
		InconclusiveChecks: []string{CheckClassicalTLS13Fallback}}
	assessNCA(r)
	requireNCA(t, r, "TLS default", unknown, unknown)
	requireNCA(t, r, "TLS fallback group", review, review)
	requireNCA(t, r, "TLS evidence", unknown, unknown)
	for _, check := range r.NCA.Checks {
		if strings.HasPrefix(check.Item, "TLS 1.2 fallback") {
			t.Fatal("the fallback used as primary appeared twice")
		}
	}
}

func TestNCAIssuesKeepEveryCheckAndSeparateOwners(t *testing.T) {
	r := hybridTLSReport()
	r.TLS.EdgeProvider = "Cloudflare"
	r.TLS.CipherSuite = "TLS_AES_256_GCM_SHA384"
	r.TLS.ClassicalTLS13Fallback = &TLSAlgorithms{"TLS_AES_128_GCM_SHA256", "X25519"}
	r.HTTP3 = &HTTP3Result{Advertised: true, Reachable: true, CipherSuite: "TLS_AES_128_GCM_SHA256", NegotiatedGroup: r.TLS.NegotiatedGroup}
	r.EmailMX = &MXResult{Hosts: []MXHostResult{{Host: "mx", Protocol: "TLSv1.3", CipherSuite: r.TLS.CipherSuite, NegotiatedGroup: r.TLS.NegotiatedGroup}}}
	assessNCA(r)

	seen := make([]int, len(r.NCA.Checks))
	owners := map[string]int{}
	for _, group := range r.NCA.Groups {
		for _, index := range group.Checks {
			seen[index]++
			if r.NCA.Checks[index].Observed == r.TLS.NegotiatedGroup {
				owners[group.Owner]++
			}
		}
	}
	for i, n := range seen {
		if n != 1 {
			t.Fatalf("check %d appeared %d times", i, n)
		}
	}
	if owners["TLS operator"] != 2 || owners["Mail operator"] != 1 || !strings.Contains(r.NCA.Scope, "Cloudflare detected on primary HTTPS") {
		t.Fatal(owners, r.NCA.Scope)
	}
	for level, want := range map[string]string{"moderate": "3 issues across 4 failed checks", "advanced": "4 issues across 6 failed checks"} {
		if summary := r.ComplianceProfiles["nca_"+level].Summary; !strings.HasPrefix(summary, want) {
			t.Errorf("%s got %q, want %q", level, summary, want)
		}
	}
}

func TestNCALookupErrors(t *testing.T) {
	r := hybridTLSReport()
	r.EmailMX = &MXResult{Checked: true, Error: "timeout"}
	r.OIDC = &OIDCResult{Checked: true, Discovered: true, Error: "timeout"}
	r.DNSSEC = &DNSSECResult{Checked: true, Error: "timeout"}
	assessNCA(r)
	for _, item := range []string{"MX", "OIDC", "DNSSEC"} {
		requireNCA(t, r, item, unknown, unknown)
	}
}

func TestNCAChain(t *testing.T) {
	leaf := CertSummary{Role: "leaf", PublicKeyAlgorithm: "ML-DSA", KeyBitsOrCurve: "ML-DSA-65", SignatureAlgorithm: "SHA384-RSA", NotBefore: "2026-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:01Z"}
	ca := CertSummary{Role: "intermediate", PublicKeyAlgorithm: "RSA", KeyBitsOrCurve: "RSA-3072", SignatureAlgorithm: "ML-DSA-87", NotBefore: leaf.NotBefore, NotAfter: "2031-01-01T00:00:00Z"}
	root := CertSummary{Role: "root", PublicKeyAlgorithm: "ML-DSA", KeyBitsOrCurve: "ML-DSA-65", SignatureAlgorithm: "ML-DSA-87", NotBefore: leaf.NotBefore, NotAfter: "2046-01-01T00:00:00Z"}
	alt := root
	alt.KeyBitsOrCurve, alt.SignatureAlgorithm = "ML-DSA-87", "ECDSA-SHA384"
	r := hybridTLSReport()
	r.Certificates = CertificateResult{Verified: true, Chain: []CertSummary{leaf, ca, root}, AlternateChains: [][]CertSummary{{leaf, alt}}}
	assessNCA(r)
	requireNCA(t, r, "Certificate 1 · leaf key", pass, fail)
	requireNCA(t, r, "Certificate 1 · leaf CA signature algorithm", fail, fail)
	requireNCA(t, r, "Certificate 1 · leaf validity", pass, fail)
	requireNCA(t, r, "Certificate 2 · intermediate validity", pass, pass)
	requireNCA(t, r, "Certificate 2 · intermediate CA signature algorithm", pass, pass)
	requireNCA(t, r, "Certificate 3 · root validity", pass, pass)
	requireNCA(t, r, "Certificate 3 · root key", fail, fail)
	requireNCA(t, r, "Certificate 3 · root CA signature algorithm", review, review)
	requireNCA(t, r, "Alternate 1 · 2 · root CA signature algorithm", fail, fail)
	leaf.SignatureAlgorithm = "ML-DSA-87"
	leaf.NotBefore, leaf.NotAfter = "2024-02-29T00:00:00Z", "2025-03-01T00:00:00Z"
	r.Certificates = CertificateResult{Chain: []CertSummary{leaf}}
	assessNCA(r)
	requireNCA(t, r, "Trust anchor", missing, missing)
	requireNCA(t, r, "Certificate 1 · leaf CA signature algorithm", review, review)
	requireNCA(t, r, "Certificate 1 · leaf validity", pass, review)
}

func TestNCAObservedOptions(t *testing.T) {
	r := hybridTLSReport()
	r.EmailMX = &MXResult{Hosts: []MXHostResult{
		{Host: "plain", Reachable: true},
		{Host: "timeout", Error: "timeout"},
		{Host: "failed", Reachable: true, Error: "handshake failed"},
	}}
	r.SSH = &SSHResult{Reachable: true, WeakAlgorithms: []string{"ssh-dss"}, LegacyExperimentalDrafts: []string{"ssh-mldsa44-ed25519@openssh.com"}}
	assessNCA(r)
	requireNCA(t, r, "MX plain", review, review)
	requireNCA(t, r, "MX timeout", unknown, unknown)
	requireNCA(t, r, "MX failed", unknown, unknown)
	requireNCA(t, r, "SSH", unknown, unknown)
	requireNCA(t, r, "Advertised SSH options outside the lists", fail, fail)
	for _, c := range r.NCA.Checks {
		if c.Item == "MX plain" && c.Observed != "STARTTLS not offered" {
			t.Fatal(c)
		}
		if c.Item == "Advertised SSH options outside the lists" && c.Observed != "ssh-dss, ssh-mldsa44-ed25519@openssh.com" {
			t.Fatal(c)
		}
	}
}

func TestNCASSH(t *testing.T) {
	r := &Report{Mode: "ssh", SSH: &SSHResult{Reachable: true, Banner: "SSH-2.0-test"}}
	assessNCA(r)
	requireNCA(t, r, "SSH", unknown, unknown)
	r.SSH = &SSHResult{Reachable: true, NegotiatedKEX: "mlkem768x25519-sha256", HostKeyAlgorithm: "ecdsa-sha2-nistp521", ReadCipher: "aes128-gcm@openssh.com", WriteCipher: "aes256-gcm@openssh.com"}
	assessNCA(r)
	requireNCA(t, r, "SSH version", review, review)
	requireNCA(t, r, "SSH key exchange", review, fail)
	requireNCA(t, r, "SSH host key", pass, pass)
	requireNCA(t, r, "SSH read", pass, fail)
	requireNCA(t, r, "SSH write", pass, pass)
	for _, c := range r.NCA.Checks {
		if strings.Contains(c.Item, "TLS") {
			t.Fatal(c.Item)
		}
	}
	if r.ComplianceProfiles["nca_moderate"].Status != "incomplete" || r.ComplianceProfiles["nca_advanced"].Status != "action_required" {
		t.Fatal(r.ComplianceProfiles)
	}
}

func TestPublishedReport(t *testing.T) {
	data, err := os.ReadFile("../public/checker/sample-result.json")
	if err != nil {
		t.Fatal(err)
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	sample := r
	scoreReport(&r)
	assessNCA(&r)
	if r.SchemaVersion != SchemaVersion || !reflect.DeepEqual(r, sample) {
		t.Fatal("published report does not match current readiness scoring or NCA evidence")
	}
}
