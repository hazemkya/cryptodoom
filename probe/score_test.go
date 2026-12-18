package probe

import (
	"strings"
	"testing"
)

func TestIncompleteAndPerfectSSH(t *testing.T) {
	s := &SSHResult{Checked: true, Reachable: true, Banner: "SSH-2.0-test", Error: "exchange incomplete"}
	r := &Report{Mode: "ssh", SSH: s}
	scoreSSHReport(r, "sample.test")
	if r.Score != 0 || r.Grade != "" || r.Status != "incomplete" || r.ComplianceProfiles["commercial_nist"].Status != "inconclusive" {
		t.Fatalf("banner-only exchange was scored: %+v", r)
	}
	web := hybridTLSReport()
	web.SSH = s
	scoreReport(web)
	if web.Status != "incomplete" || web.Score != 96 {
		t.Fatalf("the SSH gap must remain visible alongside the TLS score: %s", web.Verdict)
	}
	for _, f := range web.Findings {
		if f.ID == "ssh-classical-kex" {
			t.Fatal("banner presented as classical key exchange")
		}
	}
	s.NegotiatedKEX, s.HostKeyAlgorithm = "mlkem768x25519-sha256", "ssh-mldsa44-ed25519"
	s.IsPQKEX, s.IsPQHostKey, s.Error = true, true, ""
	s.ClassicalFallbackInconclusive = true
	scoreSSHReport(r, "sample.test")
	if r.Status != "incomplete" || r.Grade != "" || r.ComplianceProfiles["commercial_nist"].Status != "inconclusive" || strings.Contains(r.Breakdown.TrafficEncryption.Detail, "failed") {
		t.Fatal("timed-out SSH fallback must be unconfirmed")
	}
	s.ClassicalFallbackInconclusive = false
	scoreSSHReport(r, "sample.test")
	if r.Status == "ready" {
		t.Fatal("failed SSH fallback cannot produce a Ready verdict")
	}
	s.ClassicalFallbackOK = true
	scoreSSHReport(r, "sample.test")
	if r.Score != 100 || r.Status != "ready" || r.Findings == nil || len(r.Findings) != 0 {
		t.Fatal("a perfect SSH result must serialize an empty findings list")
	}
}

func TestMixedResults(t *testing.T) {
	r := hybridTLSReport()
	r.TLS.SplitRolloutDetected = true
	scoreReport(r)
	if r.Grade != "" || r.Status != "partial" || r.ComplianceProfiles["commercial_nist"].Status != "action_required" {
		t.Fatalf("split rollout reported as uniform: %s %s", r.Grade, r.Verdict)
	}
	for _, f := range r.Findings {
		if f.ID == "tls-pq-pass" {
			t.Fatal("site-wide pass on split rollout")
		}
	}
	r = &Report{Mode: "ssh", SSH: &SSHResult{Reachable: true, NegotiatedKEX: "ecdh-sha2-nistp384", ClassicalFallbackOK: true,
		HostKeyAlgorithm: "ecdsa-sha2-nistp384", AdvertisedKEX: []string{"mlkem1024nistp384-sha384", "ecdh-sha2-nistp384"}, AdvertisedHostKeys: []string{"ssh-mldsa-87"}}}
	scoreSSHReport(r, "example.test")
	if !strings.Contains(r.Verdict, "also advertised") || r.ComplianceProfiles["us_cnsa2"].Status == "aligned" {
		t.Fatal(r.Verdict, r.ComplianceProfiles)
	}
}

func TestScoreReportMatrix(t *testing.T) {
	t.Run("Grade A interim ceiling (96/100)", func(t *testing.T) {
		r := &Report{
			Host: "pqc.example.test",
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
				LeafLifetimeDays:  45,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
		scoreReport(r)
		if r.Score != 96 || r.Grade != "A" {
			t.Fatalf("got score=%d grade=%s, want 96 A", r.Score, r.Grade)
		}
	})

	t.Run("Grade A+ requires PQ certificate (100/100)", func(t *testing.T) {
		r := &Report{
			Host: "mtc.example.test",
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
				HasPQSignature:    true,
				Leaf:              &CertSummary{PublicKeyAlgorithm: "ML-DSA", KeyBitsOrCurve: "ML-DSA-65"},
				LeafLifetimeDays:  14,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
		scoreReport(r)
		if r.Score != 100 || r.Grade != "A+" {
			t.Fatalf("got score=%d grade=%s, want 100 A+", r.Score, r.Grade)
		}
	})

	t.Run("Grade D classical X25519 + RSA-2048 (45/100)", func(t *testing.T) {
		r := &Report{
			Host: "payments.example.test",
			Port: 443,
			TLS: TLSResult{
				Reachable:                true,
				Protocol:                 "TLSv1.3",
				NegotiatedGroup:          "X25519",
				NegotiatedGroupID:        "0x001D",
				PQCLevel:                 "classical_only",
				ClassicalTLS13FallbackOK: true,
			},
			Certificates: CertificateResult{
				Verified:          true,
				LeafLifetimeDays:  89,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
		scoreReport(r)
		if r.Score != 45 || r.Grade != "D" || r.Breakdown.TrafficEncryption.Score != 15 || r.Breakdown.CertificateChain.Score != 30 {
			t.Fatalf("got score=%d grade=%s breakdown=%+v, want 45 D (15+30)", r.Score, r.Grade, r.Breakdown)
		}
	})

	p256Report := func(leafNotAfter, cutoff string) *Report {
		return &Report{
			Host: "edge.example.test",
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
				HasP256CA:         true,
				P256CASubjects:    []string{"Example P-256 Intermediate CA"},
				Leaf:              &CertSummary{Role: "leaf", NotAfter: leafNotAfter},
				LeafLifetimeDays:  90,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
				P256Cutoff:        cutoff,
			},
		}
	}
	findingByID := func(r *Report, id string) *Finding {
		for i := range r.Findings {
			if r.Findings[i].ID == id {
				return &r.Findings[i]
			}
		}
		return nil
	}

	t.Run("P-256 CA caps at Grade F when the certificate is valid at the 15 March 2027 cutoff", func(t *testing.T) {
		r := p256Report("2027-04-20T00:00:00Z", P256CutoffBreaks)
		scoreReport(r)
		if r.Score != 60 || r.Grade != "F" || r.Tone != "fail" || r.Status != "vulnerable" || r.Breakdown.CertificateChain.Score != 0 {
			t.Fatalf("got score=%d grade=%s tone=%s status=%s cert=%d, want 60 F fail vulnerable 0", r.Score, r.Grade, r.Tone, r.Status, r.Breakdown.CertificateChain.Score)
		}
		f := findingByID(r, "cert-p256-ca-cutoff")
		if f == nil || f.Severity != "fail" || !strings.Contains(f.Detail, "20 April 2027") || !strings.Contains(f.Title, "15 March 2027") {
			t.Fatalf("expected fail cert-p256-ca-cutoff naming the cutoff and expiry dates, got %+v", r.Findings)
		}
		if findingByID(r, "cert-p256-ca-renewal") != nil {
			t.Fatalf("unexpected renewal warning alongside the cutoff failure: %+v", r.Findings)
		}
		if !strings.Contains(r.Verdict, "X25519MLKEM768") || !strings.Contains(r.Verdict, "still valid at 15 March 2027") {
			t.Fatalf("unexpected verdict %q", r.Verdict)
		}
	})

	t.Run("P-256 CA with classical key exchange gets the combined verdict", func(t *testing.T) {
		r := p256Report("2027-04-20T00:00:00Z", P256CutoffBreaks)
		r.TLS.NegotiatedGroup, r.TLS.NegotiatedGroupID = "X25519", "0x001D"
		r.TLS.IsPQHybrid, r.TLS.IsBrowserDefaultPQ, r.TLS.PQCLevel = false, false, "classical_only"
		scoreReport(r)
		if r.Grade != "F" || !strings.Contains(r.Verdict, "classical key exchange") || !strings.Contains(r.Verdict, "ECDSA P-256 CA") || strings.Contains(r.Verdict, "only") {
			t.Fatalf("got grade=%s verdict=%q", r.Grade, r.Verdict)
		}
	})

	t.Run("P-256 CA without a cutoff outcome is graded strictly", func(t *testing.T) {
		r := p256Report("2027-02-01T00:00:00Z", "")
		scoreReport(r)
		if r.Grade != "F" || findingByID(r, "cert-p256-ca-cutoff") == nil {
			t.Fatalf("got grade=%s findings=%+v, want F with cert-p256-ca-cutoff", r.Grade, r.Findings)
		}
	})

	t.Run("P-256 CA on a certificate expiring before the cutoff is a renewal warning, not Grade F", func(t *testing.T) {
		r := p256Report("2027-02-01T23:59:59Z", P256CutoffRenewal)
		scoreReport(r)
		if r.Breakdown.CertificateChain.Score != 20 || r.Score != 80 || r.Grade != "B" || r.Status != "partial" {
			t.Fatalf("got cert=%d total=%d grade=%s status=%s, want 20 80 B partial", r.Breakdown.CertificateChain.Score, r.Score, r.Grade, r.Status)
		}
		f := findingByID(r, "cert-p256-ca-renewal")
		if f == nil || f.Severity != "warn" || f.Impact != "-10 pts vs a classical chain" || !strings.Contains(f.Detail, "1 February 2027") {
			t.Fatalf("expected warn cert-p256-ca-renewal naming the expiry date, got %+v", r.Findings)
		}
		if findingByID(r, "cert-p256-ca-cutoff") != nil {
			t.Fatalf("unexpected cutoff failure for a certificate that expires before the cutoff: %+v", r.Findings)
		}
		// Agents read the verdict and fix goal first, so both must name the renewal deadline.
		if !strings.Contains(r.Verdict, "expires 1 February 2027") || !strings.Contains(r.Verdict, "next one must not use a P-256 CA") {
			t.Fatalf("expected verdict to flag the renewal, got %q", r.Verdict)
		}
		if !strings.Contains(r.FixGoal, "next certificate") {
			t.Fatalf("expected fix goal to target the renewal, got %q", r.FixGoal)
		}
		if r.ComplianceProfiles["commercial_nist"].Status != "action_required" {
			t.Fatalf("expected action_required while the chain still uses a P-256 CA, got %+v", r.ComplianceProfiles["commercial_nist"])
		}
	})

	t.Run("P-256 CA renewal warning still applies the SC-081 lifetime deduction", func(t *testing.T) {
		r := p256Report("2027-02-01T00:00:00Z", P256CutoffRenewal)
		r.Certificates.LeafLifetimeDays = 180
		r.Certificates.MeetsMar2027SC081 = false
		scoreReport(r)
		if r.Breakdown.CertificateChain.Score != 16 || findingByID(r, "cert-sc081-lifetime") == nil {
			t.Fatalf("got cert=%d findings=%+v, want 16 with cert-sc081-lifetime", r.Breakdown.CertificateChain.Score, r.Findings)
		}
	})

	t.Run("Leaf lifetime over 100 days deducts 4 pts under post-March 2027 SC-081 cap", func(t *testing.T) {
		r := &Report{
			Host: "longleaf.example.test",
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
				LeafLifetimeDays:  150,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: false,
			},
		}

		scoreReport(r)
		if r.Breakdown.CertificateChain.Score != 32 || r.Score != 92 {
			t.Fatalf("got cert=%d total=%d, want 32 92", r.Breakdown.CertificateChain.Score, r.Score)
		}
		if r.ComplianceProfiles["commercial_nist"].Status != "action_required" {
			t.Fatalf("expected action_required for >100d leaf, got %+v", r.ComplianceProfiles["commercial_nist"])
		}
		foundWarn := false
		for _, f := range r.Findings {
			if f.ID == "cert-sc081-lifetime" && f.Severity == "warn" && f.Impact == "-4 pts" {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected warn -4 pts cert-sc081-lifetime finding, got %+v", r.Findings)
		}
	})

	t.Run("Untrusted cert with PQ KEX gets honest Grade F verdict (not classical-only text)", func(t *testing.T) {
		r := &Report{
			Host: "selfsigned.example.test",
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
				Verified:    false,
				VerifyError: "x509: certificate signed by unknown authority",
			},
		}
		scoreReport(r)
		if r.Grade != "F" || r.StatusLabel != "Untrusted certificate" {
			t.Fatalf("got grade=%s status_label=%q verdict=%q", r.Grade, r.StatusLabel, r.Verdict)
		}
		if r.ComplianceProfiles["commercial_nist"].Status != "action_required" || r.ComplianceProfiles["eu_uk_au"].Status != "action_required" {
			t.Fatalf("expected action_required profiles on untrusted cert: %+v", r.ComplianceProfiles)
		}
	})

	t.Run("Server preferring classical over supported PQ gets 0/45 KEX and dedicated finding", func(t *testing.T) {
		r := &Report{
			Host: "misordered.example.test",
			Port: 443,
			TLS: TLSResult{
				Reachable:                    true,
				Protocol:                     "TLSv1.3",
				NegotiatedGroup:              "X25519",
				NegotiatedGroupID:            "0x001D",
				PQCLevel:                     "classical_only",
				ServerPrefersClassicalOverPQ: true,
				SupportedPQGroups:            []GroupProbe{{Name: "SecP384r1MLKEM1024", Supported: true}},
				ClassicalTLS13FallbackOK:     true,
			},
			Certificates: CertificateResult{
				Verified:          true,
				InterimStrengthOK: true,
				LeafLifetimeDays:  60,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
		scoreReport(r)
		if r.Breakdown.TrafficEncryption.Score != 15 {
			t.Fatalf("expected 15/60 traffic when server prefers classical, got %d", r.Breakdown.TrafficEncryption.Score)
		}
		found := false
		for _, f := range r.Findings {
			if f.ID == "tls-server-prefers-classical" {
				found = true
				if !strings.Contains(f.Detail, "SecP384r1MLKEM1024") || strings.Contains(f.Detail+r.FixGoal, "X25519MLKEM768") {
					t.Fatal("preference advice assumed a different hybrid was supported")
				}
			}
		}
		if !found {
			t.Fatalf("expected tls-server-prefers-classical finding, got %+v", r.Findings)
		}
	})

	t.Run("Static RSA and broken classical fallback deduct points honestly", func(t *testing.T) {
		r := &Report{
			Host: "legacy.example.test",
			Port: 443,
			TLS: TLSResult{
				Reachable:                true,
				Protocol:                 "TLSv1.3",
				NegotiatedGroup:          "X25519MLKEM768",
				NegotiatedGroupID:        "0x11EC",
				IsPQHybrid:               true,
				IsBrowserDefaultPQ:       true,
				PQCLevel:                 "hybrid_mlkem768",
				ClassicalTLS13FallbackOK: false,
				StaticRSAAccepted:        true,
			},
			Certificates: CertificateResult{
				Verified:          true,
				InterimStrengthOK: true,
				LeafLifetimeDays:  60,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
		scoreReport(r)
		// Hygiene starts at 15, loses 8 (static RSA) and 10 (broken fallback) -> floored at 0; total = 45 + 0 + 36 = 81 (Grade B).
		if r.Breakdown.TrafficEncryption.Score != 45 || r.Score != 81 || r.Grade != "B" {
			t.Fatalf("got traffic=%d total=%d grade=%s, want 45 81 B", r.Breakdown.TrafficEncryption.Score, r.Score, r.Grade)
		}
	})

	t.Run("FIPS SecP384r1MLKEM1024 gets 35/45 KEX credit instead of false 0/45", func(t *testing.T) {
		r := &Report{
			Host: "fips.example.test",
			Port: 443,
			TLS: TLSResult{
				Reachable:                true,
				Protocol:                 "TLSv1.3",
				NegotiatedGroup:          "SecP384r1MLKEM1024",
				NegotiatedGroupID:        "0x11ED",
				IsPQHybrid:               true,
				IsBrowserDefaultPQ:       false,
				PQCLevel:                 "hybrid_secp_mlkem",
				ClassicalTLS13FallbackOK: true,
				SupportedPQGroups: []GroupProbe{
					{Name: "SecP384r1MLKEM1024", CodePoint: "0x11ED", Supported: true},
				},
			},
			Certificates: CertificateResult{
				Verified:          true,
				InterimStrengthOK: true,
				LeafLifetimeDays:  60,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
		scoreReport(r)
		if r.Breakdown.TrafficEncryption.Score != 50 || r.Score != 86 || r.Grade != "B" {
			t.Fatalf("got traffic=%d total=%d grade=%s, want 50 86 B", r.Breakdown.TrafficEncryption.Score, r.Score, r.Grade)
		}
		if v := r.ComplianceProfiles["us_cnsa2"]; v.Status != "interim" || !strings.Contains(v.Summary, "calls for standalone MLKEM1024") {
			t.Fatalf("the hybrid alone does not establish standalone support: %+v", v)
		}
	})

	pqReady := func() *Report {
		return &Report{
			Host: "slow.example.test",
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
				LeafLifetimeDays:  45,
				MeetsCurrentSC081: true,
				MeetsMar2027SC081: true,
			},
		}
	}
	findingIDs := func(r *Report) map[string]bool {
		ids := map[string]bool{}
		for _, f := range r.Findings {
			ids[f.ID] = true
		}
		return ids
	}

	t.Run("Timed-out classical fallback is neither failed nor passed", func(t *testing.T) {
		r := pqReady()
		r.Port = 8443
		r.TLS.ClassicalTLS13FallbackOK = false
		r.TLS.InconclusiveChecks = []string{CheckClassicalTLS13Fallback}
		scoreReport(r)
		ids := findingIDs(r)
		if ids["tls-broken-classical-fallback"] || ids["tls-pq-pass"] || !ids["tls-checks-inconclusive"] {
			t.Fatalf("unexpected findings %v", ids)
		}
		if r.Score != 96 || r.Grade != "" {
			t.Fatalf("inconclusive check must not change the score, got %d", r.Score)
		}
		if r.Status != "incomplete" || r.Tone == "pass" || strings.Contains(r.FixGoal, "443") || !strings.Contains(r.Verdict, "8443") {
			t.Fatalf("overstated readiness: %s %s", r.Verdict, r.FixGoal)
		}
		for _, name := range []string{"commercial_nist", "eu_uk_au"} {
			if got := r.ComplianceProfiles[name].Status; got != "inconclusive" {
				t.Fatalf("%s = %q, want inconclusive", name, got)
			}
		}
	})

	t.Run("Confirmed broken classical fallback still fails", func(t *testing.T) {
		r := pqReady()
		r.Certificates.HasPQSignature = true
		r.Certificates.Leaf = &CertSummary{PublicKeyAlgorithm: "ML-DSA", KeyBitsOrCurve: "ML-DSA-65"}
		r.TLS.ClassicalTLS13FallbackOK = false
		scoreReport(r)
		if r.Score != 90 || r.Status == "ready" {
			t.Fatalf("a confirmed failure at 90 points must stay visible: %s", r.Verdict)
		}
		if ids := findingIDs(r); !ids["tls-broken-classical-fallback"] || ids["tls-checks-inconclusive"] {
			t.Fatalf("unexpected findings %v", ids)
		}
		if profile := r.ComplianceProfiles["commercial_nist"]; profile.Status != "action_required" || strings.Contains(profile.Summary, "Enable") {
			t.Fatalf("got %+v", r.ComplianceProfiles["commercial_nist"])
		}
	})

	t.Run("Timed-out legacy TLS check blocks the clean-hygiene pass", func(t *testing.T) {
		r := pqReady()
		r.TLS.InconclusiveChecks = []string{CheckTLS10}
		scoreReport(r)
		if ids := findingIDs(r); ids["tls-pq-pass"] || !ids["tls-checks-inconclusive"] {
			t.Fatalf("unexpected findings %v", ids)
		}
	})

	t.Run("Timed-out ML-KEM-1024 group makes CNSA 2.0 inconclusive", func(t *testing.T) {
		r := pqReady()
		r.TLS.SupportedPQGroups = []GroupProbe{{Name: "SecP384r1MLKEM1024", Inconclusive: true}, {Name: "MLKEM1024", Inconclusive: true}}
		r.TLS.InconclusiveChecks = []string{CheckPQGroupPrefix + "SecP384r1MLKEM1024", CheckPQGroupPrefix + "MLKEM1024"}
		scoreReport(r)
		if got := r.ComplianceProfiles["us_cnsa2"].Status; got != "inconclusive" {
			t.Fatalf("us_cnsa2 = %q, want inconclusive", got)
		}
		if got := r.ComplianceProfiles["commercial_nist"].Status; got != "aligned" {
			t.Fatalf("unrelated group timeouts must not block commercial_nist, got %q", got)
		}
	})
}
