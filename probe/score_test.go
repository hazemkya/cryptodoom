package probe

import "testing"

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

	t.Run("P-256 CA always caps at Grade F under post-March 2027 rules", func(t *testing.T) {
		r := &Report{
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
				Verified:       true,
				HasP256CA:      true,
				P256CASubjects: []string{"Example P-256 Intermediate CA"},
			},
		}

		scoreReport(r)
		if r.Score != 60 || r.Grade != "F" || r.Tone != "fail" || r.Status != "vulnerable" || r.Breakdown.CertificateChain.Score != 0 {
			t.Fatalf("got score=%d grade=%s tone=%s status=%s cert=%d, want 60 F fail vulnerable 0", r.Score, r.Grade, r.Tone, r.Status, r.Breakdown.CertificateChain.Score)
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
		if r.ComplianceProfiles["us_cnsa2"].Status != "interim" {
			t.Fatalf("expected us_cnsa2 interim status, got %+v", r.ComplianceProfiles["us_cnsa2"])
		}
	})
}
