package probe

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// scoreReport computes the deterministic 0-100 readiness score, A+-F grade,
// compliance profile verdicts, structured findings, and targeted agent fixGoal.
// It applies the planned 15 March 2027 browser trust and SC-081 rules now, so teams
// and agents migrate once instead of shipping fixes that break in March 2027:
// a certificate that is still valid on that date and chains to an ECDSA P-256 CA caps
// at Grade F, a P-256 CA chain whose certificate expires earlier is a renewal warning,
// and leaf lifetimes over 100 days lose points.
func scoreReport(r *Report) {
	connectAddr := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	sniFlag := ""
	if _, err := netip.ParseAddr(r.Host); err != nil {
		sniFlag = fmt.Sprintf(" -servername %s", r.Host)
	}
	r.OpenSSLVerifyCommands = []string{
		fmt.Sprintf("openssl s_client -connect %s%s -tls1_3 -groups X25519MLKEM768 -brief </dev/null", connectAddr, sniFlag),
		fmt.Sprintf("openssl s_client -connect %s%s -tls1_3 -groups X25519:prime256v1 -brief </dev/null", connectAddr, sniFlag),
	}

	if !r.TLS.Reachable {
		r.Score = 0
		r.Grade = "F"
		r.Status = "error"
		r.StatusLabel = "Unreachable"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("Could not complete a TLS handshake on %s:%d (%s).", r.Host, r.Port, r.TLS.Error)
		r.FixGoal = fmt.Sprintf("investigate why %s:%d failed TLS handshake and enable TLS 1.3 with X25519MLKEM768 and classical fallback", r.Host, r.Port)
		r.Breakdown = ScoreBreakdown{
			TrafficEncryption: ScorePart{Score: 0, Max: 60, Detail: r.TLS.Error},
			CertificateChain:  ScorePart{Score: 0, Max: 40, Detail: "No certificate chain retrieved."},
		}
		r.Findings = []Finding{{
			ID:       "tls-unreachable",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-100 pts",
			Title:    "TLS handshake failed",
			Detail:   r.TLS.Error,
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		}}
		r.ComplianceProfiles = buildComplianceProfiles(r)
		return
	}

	// --- 1. Traffic Encryption (60 points: 45 key exchange + 15 protocol & fallback hygiene) ---
	kexPts := 0
	var trafficNotes []string
	var findings []Finding
	var fixActions []string

	switch r.TLS.PQCLevel {
	case "hybrid_mlkem768":
		kexPts = 45
		trafficNotes = append(trafficNotes, "Negotiated RFC 10024 hybrid X25519MLKEM768 (0x11EC)")
	case "hybrid_secp_mlkem":
		kexPts = 35
		trafficNotes = append(trafficNotes, fmt.Sprintf("Negotiated NIST-curve hybrid %s (%s), but not browser-default X25519MLKEM768", r.TLS.NegotiatedGroup, r.TLS.NegotiatedGroupID))
		findings = append(findings, Finding{
			ID:       "tls-non-browser-default-pq",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-10 pts",
			Title:    fmt.Sprintf("Hybrid PQ active (%s), but browser-default X25519MLKEM768 missing", r.TLS.NegotiatedGroup),
			Detail:   "Server supports a standardized NIST-curve ML-KEM hybrid group (RFC 10024 SecP256r1MLKEM768 or SecP384r1MLKEM1024), which protects compatible FIPS clients; only the ML-KEM-1024 group is relevant to CNSA 2.0. Major browsers offer X25519MLKEM768 (0x11EC) by default on 1-RTT. Enable X25519MLKEM768 alongside your NIST-curve hybrid group.",
			FixHref:  "/guide/go-tls-mlkem/",
			FixLabel: "Go TLS & ML-KEM guide",
			RefHref:  "/guides/openssl-tls-mlkem.md",
			RefLabel: "OpenSSL 3.5 / nginx config",
		})
		fixActions = append(fixActions, "enable browser-default TLS 1.3 X25519MLKEM768 alongside existing NIST-curve ML-KEM groups (preserving classical fallback)")
	case "pure_mlkem":
		kexPts = 25
		trafficNotes = append(trafficNotes, "Negotiated pure MLKEM1024 (0x0202) without browser-default hybrid X25519MLKEM768")
		findings = append(findings, Finding{
			ID:       "tls-pure-mlkem-only",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-20 pts",
			Title:    "Pure ML-KEM-1024 only (no browser-default hybrid X25519MLKEM768)",
			Detail:   "Pure MLKEM1024 is valid for CNSA 2.0 environments, but commercial web browsers negotiate hybrid X25519MLKEM768 (0x11EC) by default. Add X25519MLKEM768 unless policy forbids hybrids.",
			FixHref:  "/guides/openssl-tls-mlkem.md",
			FixLabel: "OpenSSL 3.5 / nginx config",
			RefHref:  "/llms.txt",
			RefLabel: "Compliance profiles",
		})
		fixActions = append(fixActions, "add hybrid X25519MLKEM768 (preserving classical fallback) for commercial web browsers")
	case "draft_kyber":
		kexPts = 10
		trafficNotes = append(trafficNotes, "Accepted deprecated draft X25519Kyber768Draft00 (0x6399) instead of final RFC 10024 X25519MLKEM768 (0x11EC)")
		findings = append(findings, Finding{
			ID:       "tls-draft-kyber-only",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-35 pts",
			Title:    "Deprecated draft Kyber (0x6399) instead of final X25519MLKEM768 (0x11EC)",
			Detail:   "Modern browsers and libraries migrated from draft Kyber (0x6399) to standardized RFC 10024 X25519MLKEM768 (0x11EC). Upgrade your TLS terminator (Go 1.24+, OpenSSL 3.5+, BoringSSL/AWS-LC).",
			FixHref:  "/guide/go-tls-mlkem/",
			FixLabel: "Go TLS & ML-KEM guide",
			RefHref:  "/guides/openssl-tls-mlkem.md",
			RefLabel: "OpenSSL 3.5 / nginx config",
		})
		fixActions = append(fixActions, "upgrade from deprecated draft Kyber (0x6399) to final RFC 10024 X25519MLKEM768 (0x11EC)")
	default:
		kexPts = 0
		if r.TLS.ServerPrefersClassicalOverPQ {
			trafficNotes = append(trafficNotes, fmt.Sprintf("Server supports hybrid PQ when forced, but prefers classical %s ahead of X25519MLKEM768 for default clients", nonEmpty(r.TLS.NegotiatedGroup, "curves")))
			findings = append(findings, Finding{
				ID:       "tls-server-prefers-classical",
				Severity: "fail",
				Label:    "Fail",
				Impact:   "-45 pts",
				Title:    "Server supports PQ hybrid, but prefers classical key exchange first",
				Detail:   fmt.Sprintf("Default browser-like ClientHello negotiated classical %s even though a forced PQ probe succeeded. Reorder server group preferences to place X25519MLKEM768 ahead of X25519/P-256.", nonEmpty(r.TLS.NegotiatedGroup, "X25519")),
				FixHref:  "/guides/openssl-tls-mlkem.md",
				FixLabel: "OpenSSL 3.5 / nginx group order",
				RefHref:  "/guide/go-tls-mlkem/",
				RefLabel: "Go TLS & ML-KEM guide",
			})
			fixActions = append(fixActions, "place X25519MLKEM768 ahead of classical curves in server TLS group preference order")
		} else {
			if r.TLS.Protocol == "TLSv1.3" {
				trafficNotes = append(trafficNotes, fmt.Sprintf("TLS 1.3 active, but declined X25519MLKEM768 (0x11EC) and negotiated classical %s", nonEmpty(r.TLS.NegotiatedGroup, "key exchange")))
			} else {
				trafficNotes = append(trafficNotes, fmt.Sprintf("Negotiated %s without TLS 1.3 or hybrid post-quantum key exchange", r.TLS.Protocol))
			}
			findings = append(findings, Finding{
				ID:       "tls-no-pq-kex",
				Severity: "fail",
				Label:    "Fail",
				Impact:   "-45 pts",
				Title:    "No post-quantum hybrid key exchange",
				Detail:   fmt.Sprintf("Server declined X25519MLKEM768 (RFC 10024, 0x11EC) and negotiated %s (%s). Recorded encrypted traffic remains vulnerable to harvest-now, decrypt-later.", nonEmpty(r.TLS.NegotiatedGroup, "classical key exchange"), r.TLS.Protocol),
				FixHref:  "/guide/go-tls-mlkem/",
				FixLabel: "Go TLS & ML-KEM guide",
				RefHref:  "/guides/openssl-tls-mlkem.md",
				RefLabel: "OpenSSL 3.5 / nginx config",
			})
			fixActions = append(fixActions, "enable TLS 1.3 X25519MLKEM768 (preserving TLS 1.2 and classical fallback)")
		}
	}

	hygienePts := 15
	if r.TLS.Protocol != "TLSv1.3" {
		hygienePts -= 10
		findings = append(findings, Finding{
			ID:       "tls-no-tls13",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-10 pts",
			Title:    "TLS 1.3 not negotiated",
			Detail:   fmt.Sprintf("Server negotiated %s instead of TLS 1.3. Post-quantum hybrid key exchange requires TLS 1.3.", r.TLS.Protocol),
			FixHref:  "/guides/openssl-tls-mlkem.md",
			FixLabel: "OpenSSL 3.5 / nginx config",
		})
	}
	if r.TLS.TLS10Accepted || r.TLS.TLS11Accepted {
		hygienePts -= 10
		var legacy []string
		if r.TLS.TLS10Accepted {
			legacy = append(legacy, "TLS 1.0")
		}
		if r.TLS.TLS11Accepted {
			legacy = append(legacy, "TLS 1.1")
		}
		trafficNotes = append(trafficNotes, "accepts deprecated "+strings.Join(legacy, " & "))
		findings = append(findings, Finding{
			ID:       "tls-legacy-versions",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-10 pts",
			Title:    "Deprecated " + strings.Join(legacy, " / ") + " still accepted",
			Detail:   "RFC 8996 deprecated TLS 1.0 and TLS 1.1. Restrict server configuration to TLS 1.2 (ECDHE-only) and TLS 1.3.",
			FixHref:  "/guides/openssl-tls-mlkem.md",
			FixLabel: "OpenSSL 3.5 / nginx config",
		})
		fixActions = append(fixActions, "disable deprecated "+strings.Join(legacy, " and "))
	}
	if r.TLS.StaticRSAAccepted {
		hygienePts -= 8
		trafficNotes = append(trafficNotes, "accepts static non-PFS RSA key exchange")
		findings = append(findings, Finding{
			ID:       "tls-static-rsa",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-8 pts",
			Title:    "Static non-PFS RSA cipher suites accepted on TLS 1.2",
			Detail:   "Server accepted a static TLS_RSA_WITH_* cipher suite without forward secrecy. Compromise of the server's RSA key decrypts past sessions. Restrict TLS 1.2 to ECDHE ciphers only.",
			FixHref:  "/guides/openssl-tls-mlkem.md",
			FixLabel: "OpenSSL 3.5 / nginx config",
		})
		fixActions = append(fixActions, "disable static non-PFS TLS_RSA_WITH_* cipher suites on TLS 1.2")
	}
	if r.TLS.Protocol == "TLSv1.3" && !r.TLS.ClassicalTLS13FallbackOK && !r.TLS.inconclusive(CheckClassicalTLS13Fallback) {
		hygienePts -= 10
		trafficNotes = append(trafficNotes, "classical TLS 1.3 fallback failed")
		findings = append(findings, Finding{
			ID:       "tls-broken-classical-fallback",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-10 pts",
			Title:    "Classical TLS 1.3 fallback failed",
			Detail:   "Server rejected a classical X25519 / P-256 TLS 1.3 ClientHello. Unmigrated browsers, CLIs, and API clients will fail to connect. Keep a classical TLS 1.3 fallback alongside ML-KEM that includes X25519, P-256, and P-384 (Mozilla recommends P-384 where hybrid PQ is unavailable); in Go, leave CurvePreferences unpinned.",
			FixHref:  "/guide/go-tls-mlkem/",
			FixLabel: "Go TLS & ML-KEM guide",
		})
		fixActions = append(fixActions, "restore classical TLS 1.3 fallback (X25519, P-256, and P-384) alongside ML-KEM")
	}
	if r.TLS.MiddleboxMTUDrop {
		hygienePts -= 10
		trafficNotes = append(trafficNotes, "middlebox dropped ~1.5 KB PQ ClientHello")
		findings = append(findings, Finding{
			ID:       "tls-middlebox-mtu-drop",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-10 pts",
			Title:    "Middlebox or firewall dropped multi-packet PQ ClientHello",
			Detail:   "A ~1.5 KB ClientHello carrying X25519MLKEM768 timed out or reset while a compact classical TLS 1.3 ClientHello succeeded. Check firewalls, load balancers, WAFs, and PMTUD for fragmented ClientHello intolerance.",
			FixHref:  "/guide/go-tls-mlkem/",
			FixLabel: "Troubleshoot ClientHello sizing",
		})
		fixActions = append(fixActions, "fix middlebox/firewall drops on ~1.5 KB X25519MLKEM768 ClientHellos")
	}
	if r.TLS.SplitRolloutDetected {
		findings = append(findings, Finding{
			ID:       "tls-split-ip-rollout",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "Advisory",
			Title:    "Inconsistent PQ rollout across resolved IPv4 / IPv6 addresses",
			Detail:   "Some resolved A/AAAA endpoints negotiated hybrid PQ while others fell back to classical key exchange. Align TLS configuration across all edge/VIP nodes.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})
	}
	if hygienePts < 0 {
		hygienePts = 0
	}
	trafficScore := kexPts + hygienePts
	if trafficScore > 60 {
		trafficScore = 60
	}

	if len(r.TLS.InconclusiveChecks) > 0 {
		findings = append(findings, Finding{
			ID:       "tls-checks-inconclusive",
			Severity: "info",
			Label:    "Inconclusive",
			Impact:   "Not scored",
			Title:    "Some TLS checks timed out twice and were not scored",
			Detail:   fmt.Sprintf("No answer from %s for: %s. A timeout can come from the checker's side, so this is not evidence about the server, and these checks are neither failed nor passed. Re-run with refresh=true, or check with the openssl commands in this report.", r.Host, strings.Join(r.TLS.InconclusiveChecks, ", ")),
			FixHref:  "/llms.txt",
			FixLabel: "Checker API",
		})
	}

	if r.TLS.IsBrowserDefaultPQ && hygienePts == 15 && !r.TLS.hygieneInconclusive() {
		findings = append(findings, Finding{
			ID:       "tls-pq-pass",
			Severity: "pass",
			Label:    "Pass",
			Impact:   "+60 pts",
			Title:    "Public TLS uses X25519MLKEM768 with classical fallback",
			Detail:   "Confirmed full RFC 10024 hybrid key exchange (X25519 + NIST FIPS 203 ML-KEM-768), TLS 1.0/1.1 disabled, static RSA rejected, and classical TLS 1.3 fallback intact.",
			FixHref:  "/guide/go-tls-mlkem/",
			FixLabel: "Audit internal codebase next",
			RefHref:  "/guides/inventory.md",
			RefLabel: "Inventory procedure",
		})
	}

	// --- 2. Certificate Chain (40 points) ---
	certScore := 0
	certCapGradeF := false
	certDetail := ""
	// A P-256 CA only breaks the served certificate if it is still valid at the cutoff;
	// otherwise the risk is the renewal. Anything but an explicit "renewal" counts as
	// breaking, so a missing value is graded strictly.
	p256Breaks := r.Certificates.HasP256CA && r.Certificates.P256Cutoff != P256CutoffRenewal
	p256Renewal := false
	p256Subjects := strings.Join(r.Certificates.P256CASubjects, ", ")
	leafExpiry := leafExpiryDate(r.Certificates.Leaf)
	cutoffDate := p256CACutoff.Format("2 January 2006")
	cutoffPolicy := fmt.Sprintf("Chrome (v164+) plans to stop trusting publicly trusted certificate chains with an ECDSA P-256 CA key from %s, and Edge by that date, with no grandfathering (Chrome announced 3 December 2026, Edge 4 December 2026); Chrome says the date could move earlier. Both also urge moving your own leaf key off ECDSA P-256.", cutoffDate)

	switch {
	case !r.Certificates.Verified:
		certScore = 0
		certCapGradeF = true
		certDetail = fmt.Sprintf("Certificate chain failed trust validation: %s", r.Certificates.VerifyError)
		findings = append(findings, Finding{
			ID:       "cert-untrusted",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-40 pts",
			Title:    "Certificate chain failed verification",
			Detail:   r.Certificates.VerifyError,
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit certificate chain",
		})
		fixActions = append(fixActions, "fix the invalid or untrusted TLS certificate chain")

	case len(r.Certificates.WeakSignatureAlgorithms) > 0:
		certScore = 0
		certCapGradeF = true
		certDetail = "Weak certificate signature/key detected: " + strings.Join(r.Certificates.WeakSignatureAlgorithms, ", ")
		findings = append(findings, Finding{
			ID:       "cert-weak-sig",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-40 pts",
			Title:    "Weak signature algorithm or key size in certificate chain",
			Detail:   certDetail + ". Reissue immediately with ECDSA P-384 or RSA-3072+ and SHA-256/384.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit certificate chain",
		})
		fixActions = append(fixActions, "replace weak certificate signatures with P-384 or RSA-3072+")

	case p256Breaks:
		certScore = 0
		certCapGradeF = true
		certDetail = fmt.Sprintf("Chain uses ECDSA P-256 CA (%s) and the certificate is still valid at the %s Chrome/Edge P-256 CA cutoff.", p256Subjects, cutoffDate)
		findings = append(findings, Finding{
			ID:       "cert-p256-ca-cutoff",
			Severity: "fail",
			Label:    "Fail",
			Impact:   "-40 pts (Grade F)",
			Title:    fmt.Sprintf("Certificate is still valid at the %s Chrome/Edge P-256 CA cutoff", cutoffDate),
			Detail:   fmt.Sprintf("CA certificate(s) %s use ECDSA P-256, and this certificate is valid until %s. %s Once the cutoff applies, browsers will show a certificate error for this site. Reissue now with a chain that has no ECDSA P-256 CA (P-384 or RSA-3072+ recommended), after checking DANE TLSA and client SPKI pins.", p256Subjects, leafExpiry, cutoffPolicy),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit certificate chain & pins",
			RefHref:  "/llms.txt",
			RefLabel: "Browser cutoff policy",
		})
		fixActions = append(fixActions, "reissue the certificate under a chain with no ECDSA P-256 CA (P-384 or RSA-3072+ recommended), checking DANE TLSA / SPKI pins first")

	case r.Certificates.HasP256CA:
		// The served certificate expires before the cutoff, so only its renewal is at risk.
		p256Renewal = true
		certScore = p256RenewalCertScore
		certDetail = fmt.Sprintf("Chain uses ECDSA P-256 CA (%s); this certificate expires %s, before the %s Chrome/Edge P-256 CA cutoff, but the next one must not use a P-256 CA.", p256Subjects, leafExpiry, cutoffDate)
		if !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-p256-ca-renewal",
			Severity: "warn",
			Label:    "Warning",
			Impact:   fmt.Sprintf("-%d pts vs a classical chain", classicalCertScore-p256RenewalCertScore),
			Title:    "ECDSA P-256 CA chain: the next certificate must not use a P-256 CA",
			Detail:   fmt.Sprintf("CA certificate(s) %s use ECDSA P-256. This certificate expires %s, before the cutoff, but a renewal from the same CA probably will not: Chrome notes that a 90-day certificate issued from a P-256 CA on or after 15 December 2026 is still valid on 15 March 2027. %s Issue the next certificate under a chain with no ECDSA P-256 CA (P-384 or RSA-3072+ recommended, and scored higher here). If your CA, CDN, or ACME client renews automatically, confirm which chain its next renewal will use, and check DANE TLSA and client SPKI pins before the CA changes.", p256Subjects, leafExpiry, cutoffPolicy),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit certificate chain & pins",
			RefHref:  "/llms.txt",
			RefLabel: "Browser cutoff policy",
		})
		fixActions = append(fixActions, fmt.Sprintf("make sure the next certificate (the current one expires %s) is issued under a chain with no ECDSA P-256 CA (P-384 or RSA-3072+ recommended), checking DANE TLSA / SPKI pins first", leafExpiry))

	case r.Certificates.HasPQSignature:
		certScore = 40
		certDetail = fmt.Sprintf("Post-quantum certificate chain (%d-day leaf lifetime).", r.Certificates.LeafLifetimeDays)
		if !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-pq-pass",
			Severity: "pass",
			Label:    "Pass",
			Impact:   fmt.Sprintf("+%d pts", certScore),
			Title:    "Post-quantum certificate signatures active",
			Detail:   "Verified certificate chain uses NIST post-quantum signature algorithms.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})

	case r.Certificates.InterimStrengthOK:
		certScore = 36
		leafDesc := describeLeafShort(r.Certificates.Leaf)
		certDetail = fmt.Sprintf("%s (%d-day lifetime); no P-256 CA (A+ reserved for 2027 Merkle Tree Certificates).", leafDesc, r.Certificates.LeafLifetimeDays)
		if !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-interim-strong",
			Severity: "pass",
			Label:    "Pass",
			Impact:   fmt.Sprintf("+%d pts", certScore),
			Title:    "Strong interim chain (P-384 / RSA-3072+) free of P-256 CA keys",
			Detail:   fmt.Sprintf("%s passes Chrome/Edge's post-March 2027 P-256 CA cutoff. Remaining 4 pts await 2027 Merkle Tree Certificates; keep ACME/ARI automated for 100-day and 47-day (2029) lifetimes.", leafDesc),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit internal PKI & pins",
		})

	default:
		certScore = classicalCertScore
		leafDesc := describeLeafShort(r.Certificates.Leaf)
		certDetail = fmt.Sprintf("%s (%d-day lifetime; no P-256 CA).", leafDesc, r.Certificates.LeafLifetimeDays)
		if !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-classical-baseline",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-6 pts vs interim",
			Title:    "Classical chain passes Mar 2027 cutoff; move to P-384 or RSA-3072+ interim",
			Detail:   fmt.Sprintf("%s avoids the 15 March 2027 P-256 CA cutoff, but final NIST IR 8547 (Oct 2026) deprecates all covered classical public-key algorithms after 31 December 2030 regardless of key size. Move to a P-384 or RSA-3072+ interim chain (+6 pts; remaining 4 pts await 2027 Merkle Tree Certificates).", leafDesc),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})
		fixActions = append(fixActions, "plan a P-384 or RSA-3072+ interim certificate chain with automated short-lived renewal")
	}

	// The lifetime deduction only applies where the certificate score is not already 0.
	if !certCapGradeF && !r.Certificates.MeetsMar2027SC081 {
		findings = append(findings, Finding{
			ID:       "cert-sc081-lifetime",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-4 pts",
			Title:    fmt.Sprintf("Leaf lifetime is %d days (exceeds 100-day post-March 2027 SC-081 limit)", r.Certificates.LeafLifetimeDays),
			Detail:   "CA/B Forum Ballot SC-081 caps public TLS certificates issued from 15 March 2027 at 100 days (47 days from 15 March 2029). Certificates issued before then stay valid until they expire, but cryptodoom applies the 100-day cap now so you automate ACME renewal once.",
			FixHref:  "/llms.txt",
			FixLabel: "Timeline details",
		})
		fixActions = append(fixActions, "automate leaf certificate renewal to 100 days or less (CA/B Forum SC-081)")
	}

	// --- 3. Multi-Protocol & CDN Advisories (honest, non-inflated diagnostics) ---
	if r.TLS.CDNEdgeOnly {
		findings = append(findings, Finding{
			ID:       "cdn-edge-caveat",
			Severity: "info",
			Label:    "Edge only",
			Impact:   "Caveat",
			Title:    fmt.Sprintf("%s CDN edge detected, origin and internal services not verified", r.TLS.EdgeProvider),
			Detail:   r.TLS.EdgeCaveat,
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit origin & codebase",
		})
	}
	if r.HTTP3 != nil && r.HTTP3.Advertised {
		if r.HTTP3.UDPFragmentationSuspected {
			findings = append(findings, Finding{
				ID:       "http3-udp-frag",
				Severity: "warn",
				Label:    "Warning",
				Impact:   "HTTP/3",
				Title:    "HTTP/3 QUIC PQ handshake failed while classical HTTP/3 succeeded",
				Detail:   "Suspected UDP MTU fragmentation drop on multi-packet post-quantum QUIC Initial packets.",
				FixHref:  "/guides/openssl-tls-mlkem.md",
				FixLabel: "TLS / edge troubleshooting",
			})
		} else if r.HTTP3.Reachable && !r.HTTP3.IsPQHybrid && r.TLS.IsPQHybrid {
			findings = append(findings, Finding{
				ID:       "http3-split-stack",
				Severity: "warn",
				Label:    "Warning",
				Impact:   "HTTP/3",
				Title:    "TCP HTTPS negotiates PQ, but HTTP/3 (QUIC) is classical only",
				Detail:   fmt.Sprintf("QUIC/UDP 443 negotiated %s instead of X25519MLKEM768. Enable PQ key exchange on your HTTP/3 terminator too.", nonEmpty(r.HTTP3.NegotiatedGroup, "classical group")),
				FixHref:  "/guides/inventory.md",
				FixLabel: "Inventory procedure",
			})
		}
	}
	if r.EmailMX != nil && r.EmailMX.DANERotationHazard {
		findings = append(findings, Finding{
			ID:       "mx-dane-tlsa-pin",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "Email MX",
			Title:    "DANE TLSA records found on MX, audit pins before rotating CAs",
			Detail:   "Rotating mail server certificates without updating published DANE TLSA records can break inbound email delivery.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Pin audit checklist",
		})
	}
	if r.DNSSEC != nil && r.DNSSEC.HasTLSAPins {
		findings = append(findings, Finding{
			ID:       "https-dane-tlsa-pin",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "DANE TLSA",
			Title:    "DANE TLSA record published for port 443, update pins before CA rotation",
			Detail:   "Update or stage TLSA records before rotating away from ECDSA P-256 or RSA-2048 CA chains.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Pin audit checklist",
		})
	}
	if r.SSH != nil && r.SSH.Checked && r.SSH.Reachable {
		if len(r.SSH.LegacyExperimentalDrafts) > 0 {
			findings = append(findings, Finding{
				ID:       "ssh-experimental-mldsa",
				Severity: "warn",
				Label:    "Warning",
				Impact:   "SSH",
				Title:    "Deprecated OpenSSH 10.4 and 10.5 experimental @openssh.com ML-DSA algorithm advertised",
				Detail:   "Found " + strings.Join(r.SSH.LegacyExperimentalDrafts, ", ") + ". OpenSSH 10.6 dropped the experimental @openssh.com suffix (ssh-mldsa44-ed25519, IETF draft-ietf-sshm-composite-sigs) and no longer recognises the old names.",
				FixHref:  "/llms.txt",
				FixLabel: "OpenSSH 10.6 guidance",
			})
		}
		if !r.SSH.IsPQKEX {
			findings = append(findings, Finding{
				ID:       "ssh-classical-kex",
				Severity: "warn",
				Label:    "Warning",
				Impact:   "SSH",
				Title:    "SSH negotiated classical key exchange (" + nonEmpty(r.SSH.NegotiatedKEX, "unknown") + ")",
				Detail:   "Upgrade to OpenSSH 10.6 (or Go golang.org/x/crypto/ssh v0.38.0+ built with Go 1.24+) to enable RFC 10042 hybrid mlkem768x25519-sha256 by default.",
				FixHref:  "/llms.txt",
				FixLabel: "SSH migration guidance",
			})
		}
	}
	if r.OIDC != nil && r.OIDC.Discovered && !r.OIDC.HasPQJWK && len(r.OIDC.KeyAlgorithms) > 0 {
		findings = append(findings, Finding{
			ID:       "oidc-classical-jwks",
			Severity: "info",
			Label:    "Info",
			Impact:   "OIDC/JWKS",
			Title:    "OIDC JWKS publishes classical signing keys only",
			Detail:   fmt.Sprintf("Observed JWKS algorithms: %s. Plan dual-verification rollout toward RFC 9964 (\"kty\": \"AKP\" / ML-DSA) ahead of 2030.", strings.Join(r.OIDC.KeyAlgorithms, ", ")),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})
	}

	total := trafficScore + certScore
	grade := computeGrade(total, r.Certificates.HasPQSignature, certCapGradeF)

	r.Score = total
	r.Grade = grade
	r.Breakdown = ScoreBreakdown{
		TrafficEncryption: ScorePart{
			Score:  trafficScore,
			Max:    60,
			Detail: strings.Join(trafficNotes, "; ") + ".",
		},
		CertificateChain: ScorePart{
			Score:  certScore,
			Max:    40,
			Detail: certDetail,
		},
	}
	r.Findings = findings

	switch {
	case !r.Certificates.Verified:
		r.Status = "vulnerable"
		r.StatusLabel = "Untrusted certificate"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("Certificate chain failed trust verification (%s).", r.Certificates.VerifyError)
	case len(r.Certificates.WeakSignatureAlgorithms) > 0:
		r.Status = "vulnerable"
		r.StatusLabel = "Weak certificate"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("Certificate chain uses weak cryptography (%s).", strings.Join(r.Certificates.WeakSignatureAlgorithms, ", "))
	case p256Breaks:
		r.Status = "vulnerable"
		r.StatusLabel = "P-256 CA cutoff"
		r.Tone = "fail"
		breaks := fmt.Sprintf("the certificate chains to an ECDSA P-256 CA and is still valid at %s, when Chrome plans to stop trusting such chains (Edge by that date).", cutoffDate)
		if r.TLS.IsPQHybrid {
			r.Verdict = fmt.Sprintf("Key exchange uses %s, but %s", r.TLS.NegotiatedGroup, breaks)
		} else {
			r.Verdict = "Classical key exchange only, AND " + breaks
		}
	case grade == "A+" || grade == "A":
		r.Status = "ready"
		r.StatusLabel = "Ready"
		r.Tone = "pass"
		r.Verdict = fmt.Sprintf("Negotiates %s (%s) with a clean interim chain and classical fallback.", r.TLS.NegotiatedGroup, r.TLS.NegotiatedGroupID)
		if r.TLS.CDNEdgeOnly {
			r.Verdict += fmt.Sprintf(" %s edge only; verify origin and internal services separately.", r.TLS.EdgeProvider)
		}
	case grade == "B" || grade == "C":
		r.Status = "partial"
		r.StatusLabel = "Partial"
		r.Tone = "warn"
		r.Verdict = fmt.Sprintf("Partial post-quantum readiness (%d/100): review the findings below.", total)
	case r.TLS.PQCLevel == "draft_kyber":
		r.Status = "vulnerable"
		r.StatusLabel = "Draft Kyber"
		r.Tone = "fail"
		r.Verdict = "Server only supports deprecated draft Kyber (0x6399); upgrade to RFC 10024 X25519MLKEM768 (0x11EC)."
	case r.TLS.IsPQHybrid:
		r.Status = "vulnerable"
		r.StatusLabel = "Hygiene failure"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("Negotiates %s, but critical protocol hygiene or certificate issues capped the score at %d/100.", r.TLS.NegotiatedGroup, total)
	default:
		r.Status = "vulnerable"
		r.StatusLabel = "Vulnerable"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("%s negotiates classical %s only. Recorded traffic can be decrypted later.", r.TLS.Protocol, nonEmpty(r.TLS.NegotiatedGroup, "key exchange"))
	}

	if p256Renewal {
		r.Verdict += fmt.Sprintf(" The certificate chain uses an ECDSA P-256 CA: this certificate expires %s, before the %s Chrome/Edge cutoff, but the next one must not use a P-256 CA.", leafExpiry, cutoffDate)
	}

	if len(fixActions) > 0 {
		r.FixGoal = strings.Join(fixActions, " and ")
	} else {
		r.FixGoal = "audit CDN-to-origin TLS, internal services, SSH (OpenSSH 10.6 / RFC 10042), email MX, and application signing/key wrapping (public port 443 already passes)"
	}

	r.ComplianceProfiles = buildComplianceProfiles(r)
}

// Certificate chain scores (of 40) for classical chains. classicalCertScore is a verified
// classical chain with no P-256 CA. p256RenewalCertScore is a P-256 CA chain whose
// certificate expires before the cutoff: 10 lower, because its renewal still has to move
// CA. With hybrid ML-KEM and clean hygiene that totals 80 (Grade B) rather than a Grade F
// the served certificate does not deserve.
const (
	classicalCertScore   = 30
	p256RenewalCertScore = 20
)

func leafExpiryDate(leaf *CertSummary) string {
	if leaf != nil {
		if t, err := time.Parse(time.RFC3339, leaf.NotAfter); err == nil {
			return t.UTC().Format("2 January 2006")
		}
	}
	return "on an unknown date"
}

func computeGrade(total int, hasPQCert, capF bool) string {
	if capF {
		return "F"
	}
	switch {
	case total >= 98 && hasPQCert:
		return "A+"
	case total >= 90:
		return "A"
	case total >= 75:
		return "B"
	case total >= 60:
		return "C"
	case total >= 40:
		return "D"
	default:
		return "F"
	}
}

func buildComplianceProfiles(r *Report) map[string]ComplianceVerdict {
	profiles := make(map[string]ComplianceVerdict, 3)

	// Inconclusive checks count as clean here; unconfirmed reports the claims they block.
	unconfirmed := r.TLS.hygieneInconclusive()
	cleanHygiene := r.TLS.Reachable &&
		(r.TLS.ClassicalTLS13FallbackOK || r.TLS.inconclusive(CheckClassicalTLS13Fallback)) &&
		!r.TLS.TLS10Accepted &&
		!r.TLS.TLS11Accepted &&
		!r.TLS.StaticRSAAccepted &&
		!r.TLS.MiddleboxMTUDrop
	cleanCert := r.Certificates.Verified &&
		!r.Certificates.HasP256CA &&
		len(r.Certificates.WeakSignatureAlgorithms) == 0 &&
		r.Certificates.MeetsMar2027SC081

	// 1. Commercial Web (NIST IR 8547 final, 27 Oct 2026 + post-March 2027 browser & SC-081 rules)
	switch {
	case !r.TLS.Reachable || !cleanCert:
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "Resolve certificate trust, weak signatures, ECDSA P-256 CA exposure, or >100-day SC-081 leaf lifetime (post-March 2027 rules) and enable TLS 1.3 X25519MLKEM768.",
		}
	case r.TLS.IsBrowserDefaultPQ && cleanHygiene && unconfirmed:
		profiles["commercial_nist"] = inconclusiveVerdict(r)
	case r.TLS.IsBrowserDefaultPQ && cleanHygiene:
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "aligned",
			Summary: "Public TLS aligns with NIST IR 8547 (hybrid ML-KEM-768 active); track 2027 Merkle Tree Certificates and 100-day SC-081 renewal.",
		}
	default:
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "Enable RFC 10024 hybrid X25519MLKEM768 with clean TLS 1.2+/1.3 hygiene ahead of 2030 NIST IR 8547 deprecation.",
		}
	}

	// 2. EU / UK / APAC (BSI TR-02102-1 & ANSSI hybrid recommendations; Australia ASD ISM 2030 cutoff).
	// The ASD ISM wording was checked against the December 2026 ISM release,
	// https://www.cyber.gov.au/ism/latest/guidelines-for-cryptography (EdDSA and ML-DSA-44
	// not approved; ML-KEM-768, ML-DSA-65, AES-128/192, SHA-224/256 and classical public-key
	// algorithms not approved beyond 2030); recheck after each ISM release.
	switch {
	case r.TLS.IsPQHybrid && cleanHygiene && cleanCert && unconfirmed:
		profiles["eu_uk_au"] = inconclusiveVerdict(r)
	case r.TLS.IsPQHybrid && cleanHygiene && cleanCert:
		profiles["eu_uk_au"] = ComplianceVerdict{
			Status:  "interim",
			Summary: "Hybrid ML-KEM key exchange follows BSI and ANSSI hybrid recommendations. Australia's ASD ISM stops approving ML-KEM-768, ML-DSA-65, and classical public-key algorithms after 2030 and does not recommend hybrids, so Australian systems need ML-KEM-1024 and ML-DSA-87 by then.",
		}
	default:
		profiles["eu_uk_au"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "BSI and ANSSI recommend hybrid PQC (ANSSI aims to require PQC for products entering its qualification scheme from 2027), and Australia's ASD ISM stops approving classical public-key algorithms after 2030.",
		}
	}

	// 3. US National Security Systems (CNSA 2.0 Jan 2027 acquisition gate: Category 5 ML-KEM-1024)
	hasCat5 := hasSupportedGroup(r.TLS.SupportedPQGroups, "SecP384r1MLKEM1024") || hasSupportedGroup(r.TLS.SupportedPQGroups, "MLKEM1024")
	cat5Unknown := !hasCat5 && (r.TLS.inconclusive(CheckPQGroupPrefix+"SecP384r1MLKEM1024") || r.TLS.inconclusive(CheckPQGroupPrefix+"MLKEM1024"))
	switch {
	case (hasCat5 || cat5Unknown) && cleanHygiene && cleanCert && r.Certificates.InterimStrengthOK && (unconfirmed || cat5Unknown):
		profiles["us_cnsa2"] = inconclusiveVerdict(r)
	case hasCat5 && cleanHygiene && cleanCert && r.Certificates.InterimStrengthOK:
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "interim",
			Summary: "Category 5 ML-KEM-1024 key exchange supported; ensure AES-256 / SHA-384+ ciphers and plan ML-DSA-87 certificates (CNSA 2.0).",
		}
	default:
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "CNSA 2.0 (US National Security Systems; new acquisitions from 1 Jan 2027) requires Category 5 ML-KEM-1024 (SecP384r1MLKEM1024 or MLKEM1024), AES-256, SHA-384+, and ML-DSA-87.",
		}
	}

	return profiles
}

// hygieneChecks back the clean-hygiene pass finding and the compliance claims.
var hygieneChecks = []string{CheckClassicalTLS13Fallback, CheckTLS10, CheckTLS11, CheckStaticRSA, CheckPQClientHelloDrop}

func (t TLSResult) hygieneInconclusive() bool {
	for _, id := range hygieneChecks {
		if t.inconclusive(id) {
			return true
		}
	}
	return false
}

func inconclusiveVerdict(r *Report) ComplianceVerdict {
	return ComplianceVerdict{
		Status:  "inconclusive",
		Summary: fmt.Sprintf("Everything checked so far meets this profile, but these checks timed out and could not be confirmed: %s. Re-run with refresh=true.", strings.Join(r.TLS.InconclusiveChecks, ", ")),
	}
}

func describeLeafShort(leaf *CertSummary) string {
	if leaf == nil {
		return "Leaf certificate"
	}
	return fmt.Sprintf("%s %s leaf", leaf.PublicKeyAlgorithm, leaf.KeyBitsOrCurve)
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
