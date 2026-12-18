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
				if strings.Contains(f.Detail, "CNSA") || !strings.Contains(f.Detail, "NIST-curve hybrid") {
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

// sshServer builds the SSH result the probe would record: x/crypto's client can only
// negotiate mlkem768x25519-sha256 (or classical) and prefers classical host keys, so what a
// server supports beyond that shows up only in the advertised lists.
func sshServer(negotiatedKEX, negotiatedHostKey string, advKEX, advHostKeys []string) map[string]ComplianceVerdict {
	r := &Report{
		Host: "ssh.example.test",
		Port: 22,
		Mode: "ssh",
		SSH: &SSHResult{
			Checked:             true,
			Reachable:           true,
			NegotiatedKEX:       negotiatedKEX,
			IsPQKEX:             isPQSSHKEX(negotiatedKEX),
			ClassicalFallbackOK: true,
			HostKeyAlgorithm:    negotiatedHostKey,
			IsPQHostKey:         isPQSSHHostKey(negotiatedHostKey),
			AdvertisedKEX:       advKEX,
			AdvertisedHostKeys:  advHostKeys,
		},
	}
	scoreSSHReport(r, "ssh.example.test:22")
	return r.ComplianceProfiles
}

func TestSSHComplianceProfiles(t *testing.T) {
	openSSH106KEX := []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256"}
	openSSH106HostKeys := []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "ssh-mldsa44-ed25519"}
	cat5KEX := []string{"mlkem1024nistp384-sha384", "mlkem768x25519-sha256", "curve25519-sha256"}

	t.Run("OpenSSH 10.6 defaults: EU/UK/AU interim with the Australian caveats, CNSA 2.0 action required", func(t *testing.T) {
		p := sshServer("mlkem768x25519-sha256", "ssh-ed25519", openSSH106KEX, openSSH106HostKeys)
		eu := p["eu_uk_au"]
		if eu.Status != "interim" || strings.Contains(eu.Summary, "BSI") || !strings.Contains(eu.Summary, "Ed25519") || !strings.Contains(eu.Summary, "ML-KEM-768") {
			t.Fatalf("eu_uk_au: got %+v", eu)
		}
		if got := p["us_cnsa2"]; got.Status != "action_required" || !strings.Contains(got.Summary, "Category 3") {
			t.Fatalf("us_cnsa2: got %+v", got)
		}
	})

	t.Run("CNSA distinguishes advertised options from a confirmed exchange", func(t *testing.T) {
		p := sshServer("mlkem768x25519-sha256", "ssh-ed25519", cat5KEX, []string{"ssh-ed25519", "ssh-mldsa-87"})
		if got := p["us_cnsa2"]; got.Status != "inconclusive" || !strings.Contains(got.Summary, "advertised") {
			t.Fatalf("overstated an offer: %+v", got)
		}
		selected := sshServer(cat5KEX[0], "ssh-mldsa-87", cat5KEX, []string{"ssh-mldsa-87"})
		if got := selected["us_cnsa2"]; got.Status != "aligned" {
			t.Fatalf("negotiated pair: %+v", got)
		}
		eu := p["eu_uk_au"]
		if !strings.Contains(eu.Summary, "BSI TR-02102-4") || !strings.Contains(eu.Summary, "intends to recommend") || strings.Contains(eu.Summary, "ML-KEM-768") {
			t.Fatalf("eu_uk_au with ML-KEM-1024 offered: got %+v", eu)
		}
	})

	t.Run("ML-KEM-1024 without an ML-DSA-87 host key is interim and names the offered host keys", func(t *testing.T) {
		for _, hostKeys := range [][]string{{"ssh-ed25519", "ssh-mldsa44-ed25519"}, {"ssh-mldsa-65"}} {
			got := sshServer("mlkem768x25519-sha256", hostKeys[0], cat5KEX, hostKeys)["us_cnsa2"]
			if got.Status != "interim" || !strings.Contains(got.Summary, "no ML-DSA-87 host key") || !strings.Contains(got.Summary, hostKeys[0]) {
				t.Fatalf("%v: got %+v", hostKeys, got)
			}
		}
	})

	t.Run("classical-only server needs action on every profile", func(t *testing.T) {
		p := sshServer("curve25519-sha256", "ssh-ed25519", []string{"curve25519-sha256", "ecdh-sha2-nistp256"}, []string{"ssh-ed25519", "rsa-sha2-512"})
		for _, name := range []string{"commercial_nist", "eu_uk_au", "us_cnsa2"} {
			if got := p[name]; got.Status != "action_required" {
				t.Fatalf("%s: got %+v, want action_required", name, got)
			}
		}
	})
}
