package probe

import (
	"strings"
	"testing"
)

func hybridTLSReport() *Report {
	return &Report{
		Host: "hybrid.example.test",
		Port: 443,
		TLS: TLSResult{
			Reachable:                true,
			Protocol:                 "TLSv1.3",
			NegotiatedGroup:          "X25519MLKEM768",
			NegotiatedGroupID:        "0x11EC",
			IsPQHybrid:               true,
			IsBrowserDefaultPQ:       true,
			PQCLevel:                 "hybrid_mlkem768",
			ClassicalTLS13FallbackOK: true,
		},
		Certificates: CertificateResult{
			Verified:          true,
			InterimStrengthOK: true,
			LeafLifetimeDays:  60,
			MeetsCurrentSC081: true,
			MeetsMar2027SC081: true,
		},
	}
}

func TestComplianceProfilesDoNotOverstatePolicy(t *testing.T) {
	t.Run("EU/UK/AU interim warns that Australia stops approving ML-KEM-768 after 2030", func(t *testing.T) {
		r := hybridTLSReport()
		scoreReport(r)
		eu := r.ComplianceProfiles["eu_uk_au"]
		if eu.Status != "interim" || !strings.Contains(eu.Summary, "ML-KEM-1024") || !strings.Contains(eu.Summary, "ML-KEM-768") || strings.Contains(eu.Summary, "satisf") {
			t.Fatalf("got %+v", eu)
		}
	})

	t.Run("NIST-curve hybrid is not described as a CNSA hybrid", func(t *testing.T) {
		r := hybridTLSReport()
		r.TLS.NegotiatedGroup, r.TLS.NegotiatedGroupID = "SecP256r1MLKEM768", "0x11EB"
		r.TLS.IsBrowserDefaultPQ, r.TLS.PQCLevel = false, "hybrid_secp_mlkem"
		scoreReport(r)
		for _, f := range r.Findings {
			if f.ID == "tls-non-browser-default-pq" {
				if strings.Contains(f.Detail, "FIPS/CNSA") || !strings.Contains(f.Detail, "only the ML-KEM-1024 group is relevant to CNSA 2.0") {
					t.Fatalf("unexpected detail %q", f.Detail)
				}
				return
			}
		}
		t.Fatalf("expected tls-non-browser-default-pq finding, got %+v", r.Findings)
	})

	t.Run("broken classical fallback asks for P-384 in the fallback", func(t *testing.T) {
		r := hybridTLSReport()
		r.TLS.ClassicalTLS13FallbackOK = false
		scoreReport(r)
		if !strings.Contains(r.FixGoal, "P-384") {
			t.Fatalf("fix goal %q does not mention P-384", r.FixGoal)
		}
	})
}

func scoredSSH(kex, hostKey string) map[string]ComplianceVerdict {
	r := &Report{
		Host: "ssh.example.test",
		Port: 22,
		Mode: "ssh",
		SSH: &SSHResult{
			Checked:             true,
			Reachable:           true,
			NegotiatedKEX:       kex,
			IsPQKEX:             true,
			ClassicalFallbackOK: true,
			HostKeyAlgorithm:    hostKey,
			IsPQHostKey:         isPQSSHHostKey(hostKey),
		},
	}
	scoreSSHReport(r, "ssh.example.test:22")
	return r.ComplianceProfiles
}

func TestSSHComplianceProfiles(t *testing.T) {
	t.Run("CNSA 2.0 aligned only with an ML-DSA-87 host key", func(t *testing.T) {
		if got := scoredSSH("mlkem1024nistp384-sha384", "ssh-mldsa-87")["us_cnsa2"]; got.Status != "aligned" {
			t.Fatalf("ML-DSA-87 host key: got %+v, want aligned", got)
		}
		for _, hostKey := range []string{"ssh-mldsa44-ed25519", "ssh-mldsa-65", "ssh-ed25519"} {
			got := scoredSSH("mlkem1024nistp384-sha384", hostKey)["us_cnsa2"]
			if got.Status == "aligned" || !strings.Contains(got.Summary, "not ML-DSA-87") {
				t.Fatalf("%s host key: got %+v, want non-aligned naming ML-DSA-87", hostKey, got)
			}
		}
	})

	t.Run("EU/UK/AU is interim and names BSI only for NIST-curve hybrids", func(t *testing.T) {
		x := scoredSSH("mlkem768x25519-sha256", "ssh-ed25519")["eu_uk_au"]
		if x.Status != "interim" || strings.Contains(x.Summary, "BSI") || !strings.Contains(x.Summary, "Australia") || !strings.Contains(x.Summary, "ML-KEM-768") {
			t.Fatalf("mlkem768x25519: got %+v", x)
		}
		n := scoredSSH("mlkem768nistp256-sha256", "ssh-ed25519")["eu_uk_au"]
		if n.Status != "interim" || !strings.Contains(n.Summary, "BSI TR-02102-4") {
			t.Fatalf("mlkem768nistp256: got %+v", n)
		}
		big := scoredSSH("mlkem1024nistp384-sha384", "ssh-ed25519")["eu_uk_au"]
		if strings.Contains(big.Summary, "ML-KEM-768") {
			t.Fatalf("mlkem1024 KEX should not be told ML-KEM-768 expires: %+v", big)
		}
	})
}
