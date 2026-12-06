package probe

import (
	"testing"
	"time"
)

func TestScoreReportMatrix(t *testing.T) {
	beforeCutoff := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	onCutoff := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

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
		scoreReport(r, beforeCutoff)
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
		scoreReport(r, beforeCutoff)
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
		scoreReport(r, beforeCutoff)
		if r.Score != 45 || r.Grade != "D" || r.Breakdown.TrafficEncryption.Score != 15 || r.Breakdown.CertificateChain.Score != 30 {
			t.Fatalf("got score=%d grade=%s breakdown=%+v, want 45 D (15+30)", r.Score, r.Grade, r.Breakdown)
		}
	})

	t.Run("P-256 CA scores Grade C (60/100) before cutoff and Grade F on cutoff", func(t *testing.T) {
		makeRep := func() *Report {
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
					Verified:       true,
					HasP256CA:      true,
					P256CASubjects: []string{"Example P-256 Intermediate CA"},
				},
			}
		}

		r1 := makeRep()
		scoreReport(r1, beforeCutoff)
		if r1.Score != 60 || r1.Grade != "C" || r1.Breakdown.CertificateChain.Score != 0 {
			t.Fatalf("before cutoff got score=%d grade=%s cert=%d, want 60 C 0", r1.Score, r1.Grade, r1.Breakdown.CertificateChain.Score)
		}

		r2 := makeRep()
		scoreReport(r2, onCutoff)
		if r2.Grade != "F" || r2.Tone != "fail" || r2.Status != "vulnerable" {
			t.Fatalf("on cutoff expected Grade F + fail tone, got grade=%s tone=%s status=%s", r2.Grade, r2.Tone, r2.Status)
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
		scoreReport(r, beforeCutoff)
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
		scoreReport(r, beforeCutoff)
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
		scoreReport(r, beforeCutoff)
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
		scoreReport(r, beforeCutoff)
		if r.Breakdown.TrafficEncryption.Score != 50 || r.Score != 86 || r.Grade != "B" {
			t.Fatalf("got traffic=%d total=%d grade=%s, want 50 86 B", r.Breakdown.TrafficEncryption.Score, r.Score, r.Grade)
		}
		if r.ComplianceProfiles["us_cnsa2"].Status != "interim" {
			t.Fatalf("expected us_cnsa2 interim status, got %+v", r.ComplianceProfiles["us_cnsa2"])
		}
	})
}
