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
		fmt.Sprintf("openssl s_client -connect %s%s -brief </dev/null", connectAddr, sniFlag),
		fmt.Sprintf("openssl s_client -connect %s%s -tls1_3 -groups X25519MLKEM768 -brief </dev/null", connectAddr, sniFlag),
		fmt.Sprintf("openssl s_client -connect %s%s -tls1_3 -groups X25519:prime256v1:secp384r1 -brief </dev/null", connectAddr, sniFlag),
	}

	if !r.TLS.Reachable {
		r.Score = 0
		r.Grade = ""
		r.Status = "incomplete"
		r.StatusLabel = "Unreachable"
		r.Tone = "warn"
		r.Verdict = fmt.Sprintf("Could not complete a TLS handshake on %s:%d (%s).", r.Host, r.Port, r.TLS.Error)
		r.FixGoal = "investigate the TLS handshake failure and repeat the check before changing TLS settings"
		r.Breakdown = ScoreBreakdown{
			TrafficEncryption: ScorePart{Score: 0, Max: 60, Detail: r.TLS.Error},
			CertificateChain:  ScorePart{Score: 0, Max: 40, Detail: "No certificate chain retrieved."},
		}
		r.Findings = []Finding{{
			ID:       "tls-unreachable",
			Severity: "info",
			Label:    "Unconfirmed",
			Impact:   "Not scored",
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
			Title:    fmt.Sprintf("Negotiated %s instead of browser-default X25519MLKEM768", r.TLS.NegotiatedGroup),
			Detail:   "A NIST-curve hybrid was negotiated. For commercial browser compatibility, check support and preference for X25519MLKEM768 (0x11EC).",
			FixHref:  "/guides/go-tls-mlkem.md",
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
			Title:    "Negotiated standalone ML-KEM-1024",
			Detail:   "Commercial browsers normally use hybrid X25519MLKEM768 (0x11EC). Verify browser compatibility where policy permits hybrids.",
			FixHref:  "/guides/openssl-tls-mlkem.md",
			FixLabel: "OpenSSL 3.5 / nginx config",
			RefHref:  "/llms.txt",
			RefLabel: "Compliance profiles",
		})
		fixActions = append(fixActions, "confirm browser compatibility requirements before adding hybrid X25519MLKEM768 or classical fallback")
	default:
		kexPts = 0
		if r.TLS.ServerPrefersClassicalOverPQ {
			detail := fmt.Sprintf("The default connection negotiated %s. Separate checks succeeded with %s.", r.TLS.NegotiatedGroup, strings.Join(r.TLS.supportedHybrids(), ", "))
			trafficNotes = append(trafficNotes, strings.TrimSuffix(detail, "."))
			findings = append(findings, Finding{
				ID:       "tls-server-prefers-classical",
				Severity: "fail",
				Label:    "Fail",
				Impact:   "-45 pts",
				Title:    "Server supports PQ hybrid, but prefers classical key exchange first",
				Detail:   detail + " Check group preferences and confirm the default connection negotiates an approved hybrid.",
				FixHref:  "/guides/openssl-tls-mlkem.md",
				FixLabel: "OpenSSL 3.5 / nginx group order",
				RefHref:  "/guides/go-tls-mlkem.md",
				RefLabel: "Go TLS & ML-KEM guide",
			})
			fixActions = append(fixActions, "prefer a supported, policy-approved hybrid over classical curves and verify default negotiation")
		} else {
			detail := fmt.Sprintf("The observed %s handshake negotiated %s.", r.TLS.Protocol, nonEmpty(r.TLS.NegotiatedGroup, "classical key exchange"))
			if r.TLS.UsedClassicalFallback {
				detail = "The default handshake failed. " + detail + " This result is from the classical fallback."
			}
			if hasSupportedGroup(r.TLS.SupportedPQGroups, "MLKEM1024") {
				detail += " Standalone MLKEM1024 succeeded in a separate capability check."
			}
			trafficNotes = append(trafficNotes, strings.TrimSuffix(detail, "."))
			findings = append(findings, Finding{
				ID:       "tls-no-pq-kex",
				Severity: "fail",
				Label:    "Fail",
				Impact:   "-45 pts",
				Title:    "Classical key exchange negotiated",
				Detail:   detail + " Recorded traffic from classical sessions remains at risk.",
				FixHref:  "/guides/go-tls-mlkem.md",
				FixLabel: "Go TLS & ML-KEM guide",
				RefHref:  "/guides/openssl-tls-mlkem.md",
				RefLabel: "OpenSSL 3.5 / nginx config",
			})
			fixActions = append(fixActions, "enable TLS 1.3 X25519MLKEM768 (preserving TLS 1.2 and classical fallback)")
		}
	}

	if r.TLS.DraftKyberAccepted {
		findings = append(findings, Finding{
			ID:       "tls-draft-kyber",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "Advisory",
			Title:    "Deprecated draft Kyber (0x6399) still accepted",
			Detail:   "A separate capability check found the obsolete draft group. Retire it after migrating clients to standardized ML-KEM.",
			FixHref:  "/guides/openssl-tls-mlkem.md",
			FixLabel: "OpenSSL 3.5 / nginx config",
		})
		fixActions = append(fixActions, "retire the obsolete draft Kyber group")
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
			Detail:   "The TLS 1.3 offer with X25519, P-256 and P-384 failed. Check compatibility with required clients and the applicable fallback policy.",
			FixHref:  "/guides/go-tls-mlkem.md",
			FixLabel: "Go TLS & ML-KEM guide",
		})
		fixActions = append(fixActions, "check whether policy permits classical TLS 1.3 fallback (X25519, P-256 and P-384) before enabling it")
	}
	if r.TLS.MiddleboxMTUDrop {
		trafficNotes = append(trafficNotes, "larger ClientHello did not complete")
		findings = append(findings, Finding{
			ID:       "tls-middlebox-mtu-drop",
			Severity: "warn",
			Label:    "Review",
			Impact:   "Advisory",
			Title:    "Larger ClientHello did not complete",
			Detail:   "A larger ClientHello timed out or reset while a compact classical TLS 1.3 ClientHello succeeded. The offers also differed in supported groups. Confirm the cause locally.",
			FixHref:  "/guides/go-tls-mlkem.md",
			FixLabel: "Troubleshoot ClientHello sizing",
		})
		fixActions = append(fixActions, "confirm the cause of the larger ClientHello failure before changing network settings")
	}
	if r.TLS.SplitRolloutDetected {
		fixActions = append(fixActions, "align TLS settings across the sampled addresses")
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
		fixActions = append(fixActions, "repeat the inconclusive TLS checks before relying on the result")
		findings = append(findings, Finding{
			ID:       "tls-checks-inconclusive",
			Severity: "info",
			Label:    "Inconclusive",
			Impact:   "Not scored",
			Title:    "Some TLS checks timed out and were not scored",
			Detail:   fmt.Sprintf("No answer from %s for: %s. A timeout can come from the checker's side, so this is not evidence about the server, and these checks are neither failed nor passed. Re-run with refresh=true, or check with the openssl commands in this report.", r.Host, strings.Join(r.TLS.InconclusiveChecks, ", ")),
			FixHref:  "/llms.txt",
			FixLabel: "Checker API",
		})
	}

	if r.TLS.IsBrowserDefaultPQ && hygienePts == 15 && !r.TLS.hygieneInconclusive() && !r.TLS.SplitRolloutDetected {
		findings = append(findings, Finding{
			ID:       "tls-pq-pass",
			Severity: "pass",
			Label:    "Pass",
			Impact:   "+60 pts",
			Title:    "TLS uses X25519MLKEM768 with classical fallback",
			Detail:   "Confirmed full RFC 10024 hybrid key exchange (X25519 + NIST FIPS 203 ML-KEM-768), TLS 1.0/1.1 disabled, static RSA rejected, and classical TLS 1.3 fallback intact.",
			FixHref:  "/guides/go-tls-mlkem.md",
			FixLabel: "Audit internal codebase next",
			RefHref:  "/guides/inventory.md",
			RefLabel: "Inventory procedure",
		})
	}

	// --- 2. Certificate Chain (40 points) ---
	// The issuer signed the certificate. The leaf key authenticates the endpoint.
	leaf := r.Certificates.Leaf
	pqCert := r.Certificates.HasPQSignature && leaf != nil && (leaf.PublicKeyAlgorithm == "ML-DSA" || leaf.PublicKeyAlgorithm == "SLH-DSA")
	certScore := 0
	certCapGradeF := false
	certDetail := ""
	// A P-256 CA only breaks the served certificate if it is still valid at the cutoff;
	// otherwise the risk is the renewal. Anything but an explicit "renewal" counts as
	// breaking, so a missing value is graded strictly.
	public := !r.Certificates.PrivatePKI
	p256Breaks := public && r.Certificates.HasP256CA && r.Certificates.P256Cutoff != P256CutoffRenewal
	p256Renewal := false
	p256Subjects := strings.Join(r.Certificates.P256CASubjects, ", ")
	leafExpiry := leafExpiryDate(r.Certificates.Leaf)
	cutoffDate := p256CACutoff.Format("2 January 2006")
	cutoffPolicy := fmt.Sprintf("Chrome plans to restrict P-256 CA keys in chains to Chrome Root Store roots from %s. Locally trusted private PKIs are outside that change. Confirm the trust path in the intended clients.", cutoffDate)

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
			Detail:   fmt.Sprintf("CA certificate(s) %s use ECDSA P-256, and this certificate is valid until %s. %s For affected chains, check DANE TLSA and client SPKI pins before reissuing under a different CA.", p256Subjects, leafExpiry, cutoffPolicy),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit certificate chain & pins",
			RefHref:  "/llms.txt",
			RefLabel: "Browser cutoff policy",
		})
		fixActions = append(fixActions, "confirm public trust scope and reissue affected chains without P-256 CA keys after checking DANE TLSA and SPKI pins")

	case public && r.Certificates.HasP256CA:
		// The served certificate expires before the cutoff, so only its renewal is at risk.
		p256Renewal = true
		certScore = p256RenewalCertScore
		certDetail = fmt.Sprintf("Chain uses ECDSA P-256 CA (%s). This certificate expires %s, before the %s public trust cutoff.", p256Subjects, leafExpiry, cutoffDate)
		if public && !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-p256-ca-renewal",
			Severity: "warn",
			Label:    "Warning",
			Impact:   fmt.Sprintf("-%d pts vs a classical chain", classicalCertScore-p256RenewalCertScore),
			Title:    "Check the public trust path before renewing a P-256 CA chain",
			Detail:   fmt.Sprintf("This certificate expires %s. Its renewal may span the cutoff. %s Confirm the renewal chain with your CA or CDN and check client pins.", leafExpiry, cutoffPolicy),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit certificate chain & pins",
			RefHref:  "/llms.txt",
			RefLabel: "Browser cutoff policy",
		})
		fixActions = append(fixActions, fmt.Sprintf("confirm public trust scope and move the next certificate to an unaffected chain before %s if needed, checking DANE TLSA and SPKI pins first", leafExpiry))

	case pqCert:
		certScore = 40
		certDetail = fmt.Sprintf("Post-quantum certificate chain (%d-day leaf lifetime).", r.Certificates.LeafLifetimeDays)
		if public && !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-pq-pass",
			Severity: "pass",
			Label:    "Pass",
			Impact:   fmt.Sprintf("+%d pts", certScore),
			Title:    "Post-quantum leaf key and certificate signatures",
			Detail:   "The selected trust path has a post-quantum leaf key and post-quantum certificate signature algorithms through the root.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})

	case !public:
		certScore = classicalCertScore
		if r.Certificates.InterimStrengthOK {
			certScore = 36
		}
		certDetail = fmt.Sprintf("%s verified with the supplied private trust store (%d-day lifetime). Review internal renewal policy.", describeLeafShort(leaf), r.Certificates.LeafLifetimeDays)
		fixActions = append(fixActions, "verify private PKI renewal and signature migration with the service owner")

	case r.Certificates.InterimStrengthOK:
		certScore = 36
		leafDesc := describeLeafShort(r.Certificates.Leaf)
		certDetail = fmt.Sprintf("%s (%d-day lifetime); no P-256 CA.", leafDesc, r.Certificates.LeafLifetimeDays)
		if public && !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-interim-strong",
			Severity: "pass",
			Label:    "Pass",
			Impact:   fmt.Sprintf("+%d pts", certScore),
			Title:    "Strong interim chain free of P-256 CA keys",
			Detail:   fmt.Sprintf("%s passes Chrome/Edge's post-March 2027 P-256 CA cutoff. Full certificate credit requires a post-quantum leaf key and post-quantum signatures through the root.", leafDesc),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Audit internal PKI & pins",
		})

	default:
		certScore = classicalCertScore
		leafDesc := describeLeafShort(r.Certificates.Leaf)
		certDetail = fmt.Sprintf("%s (%d-day lifetime; no P-256 CA).", leafDesc, r.Certificates.LeafLifetimeDays)
		if public && !r.Certificates.MeetsMar2027SC081 {
			certScore -= 4
			certDetail += " Leaf exceeds 100-day post-March 2027 CA/B Forum SC-081 limit."
		}
		findings = append(findings, Finding{
			ID:       "cert-classical-baseline",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-6 pts vs interim",
			Title:    "Plan the transition from a classical certificate",
			Detail:   fmt.Sprintf("%s is classical. P-384 or RSA-3072+ earns interim credit in this checker. Both still require a post-quantum migration plan.", leafDesc),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})
		fixActions = append(fixActions, "plan a P-384 or RSA-3072+ interim certificate chain with automated short-lived renewal")
	}

	// The lifetime deduction only applies where the certificate score is not already 0.
	if public && !certCapGradeF && !r.Certificates.MeetsMar2027SC081 {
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
		fixActions = append(fixActions, "verify the CDN-to-origin connection separately")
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
		if r.HTTP3.Error != "" && r.HTTP3.Reachable {
			findings = append(findings, Finding{
				ID:       "http3-udp-frag",
				Severity: "warn",
				Label:    "Warning",
				Impact:   "HTTP/3",
				Title:    "HTTP/3 QUIC PQ handshake failed while classical HTTP/3 succeeded",
				Detail:   "The default connection did not complete. Confirm the cause locally before changing the QUIC configuration.",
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
				Detail:   fmt.Sprintf("QUIC/UDP %d negotiated %s. Review key exchange on your HTTP/3 terminator.", r.Port, nonEmpty(r.HTTP3.NegotiatedGroup, "a classical group")),
				FixHref:  "/guides/inventory.md",
				FixLabel: "Inventory procedure",
			})
		}
	}
	if mx := r.EmailMX; mx != nil {
		for _, host := range mx.Hosts {
			if host.Error != "" || !host.Reachable {
				continue
			}
			var issues []string
			if !host.STARTTLS {
				issues = append(issues, "STARTTLS was not offered. Confirm the mail transport policy and enable encryption where required.")
			} else if !host.IsPQHybrid && host.NegotiatedGroup != "" && host.NegotiatedGroup != "MLKEM1024" {
				issues = append(issues, "STARTTLS negotiated "+host.NegotiatedGroup+". Review hybrid key exchange with the mail provider.")
			}
			if host.HasP256CA {
				issues = append(issues, "A P-256 CA was observed. Check trust paths and pins before rotation.")
			}
			if len(issues) > 0 {
				findings = append(findings, Finding{ID: "mx-transport", Severity: "warn", Label: "Review", Impact: "Email MX", Title: "Review mail transport for " + host.Host, Detail: strings.Join(issues, " ")})
			}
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
			Title:    fmt.Sprintf("DANE TLSA record published for port %d, update pins before CA rotation", r.Port),
			Detail:   "Update or stage TLSA records before rotating away from ECDSA P-256 or RSA-2048 CA chains.",
			FixHref:  "/guides/inventory.md",
			FixLabel: "Pin audit checklist",
		})
	}
	sshIncomplete := r.SSH != nil && r.SSH.Checked && (r.SSH.NegotiatedKEX == "" || r.SSH.ClassicalFallbackInconclusive)
	if sshIncomplete {
		findings = append(findings, sshIncompleteFinding(r.SSH))
		fixActions = append(fixActions, "repeat the incomplete SSH check")
	}
	if r.SSH != nil && r.SSH.Checked && r.SSH.NegotiatedKEX != "" {
		if len(r.SSH.LegacyExperimentalDrafts) > 0 {
			findings = append(findings, Finding{
				ID:       "ssh-experimental-mldsa",
				Severity: "warn",
				Label:    "Warning",
				Impact:   "SSH",
				Title:    "Deprecated OpenSSH 10.4 and 10.5 experimental @openssh.com ML-DSA algorithm advertised",
				Detail:   "Found " + strings.Join(r.SSH.LegacyExperimentalDrafts, ", ") + ". OpenSSH 10.6 dropped the experimental @openssh.com suffix (ssh-mldsa44-ed25519, IETF draft-ietf-sshm-composite-sigs) and no longer recognises the old names.",
				FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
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
				Detail:   "Check the client and server preferences against the advertised options.",
				FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
				FixLabel: "SSH migration guidance",
			})
		}
	}
	if r.OIDC != nil && r.OIDC.Discovered && r.OIDC.Error == "" && r.OIDC.UnconfirmedKeys == 0 && !r.OIDC.HasPQJWK && len(r.OIDC.KeyAlgorithms) > 0 {
		findings = append(findings, Finding{
			ID:       "oidc-classical-jwks",
			Severity: "info",
			Label:    "Info",
			Impact:   "OIDC/JWKS",
			Title:    "No post-quantum signing keys identified in the published JWKS",
			Detail:   fmt.Sprintf("Observed JWKS algorithms: %s. Plan dual-verification rollout toward RFC 9964 (\"kty\": \"AKP\" / ML-DSA) ahead of 2030.", strings.Join(r.OIDC.KeyAlgorithms, ", ")),
			FixHref:  "/guides/inventory.md",
			FixLabel: "Inventory procedure",
		})
	}

	for _, f := range findings {
		if f.Severity == "warn" && (f.Impact == "Email MX" || f.Impact == "DANE TLSA" || f.Impact == "HTTP/3" || f.Impact == "SSH") {
			fixActions = append(fixActions, "review the additional protocol findings with their service owners")
			break
		}
	}

	total := trafficScore + certScore
	grade := computeGrade(total, pqCert, certCapGradeF)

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
	r.ComplianceProfiles = buildComplianceProfiles(r)
	commercial := r.ComplianceProfiles["commercial_nist"].Status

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
		breaks := fmt.Sprintf("the certificate chains to an ECDSA P-256 CA and is still valid at %s. Chrome's planned cutoff applies to Chrome Root Store paths and excludes locally trusted private PKIs.", cutoffDate)
		if r.TLS.IsPQHybrid || r.TLS.PQCLevel == "pure_mlkem" {
			r.Verdict = fmt.Sprintf("Key exchange uses %s, but %s", r.TLS.NegotiatedGroup, breaks)
		} else {
			r.Verdict = "This session negotiated a classical key exchange and " + breaks
		}
	case r.TLS.SplitRolloutDetected:
		r.Grade, r.Status, r.StatusLabel, r.Tone = "", "partial", "Mixed rollout", "warn"
		r.Verdict = "Some sampled addresses used hybrid key exchange and others used classical key exchange. Check each address before relying on a site-wide result."
	case r.TLS.hygieneInconclusive():
		r.Grade = ""
		r.Status, r.StatusLabel, r.Tone = "incomplete", "Incomplete", "warn"
		r.Verdict = fmt.Sprintf("TLS on port %d negotiated %s. Required checks timed out. Retry to obtain a grade.", r.Port, r.TLS.NegotiatedGroup)
	case sshIncomplete:
		r.Grade = ""
		r.Status, r.StatusLabel, r.Tone = "incomplete", "SSH incomplete", "warn"
		r.Verdict = "The requested SSH check is incomplete. Review the TLS findings and retry SSH before relying on a grade."
	case (grade == "A+" || grade == "A") && commercial == "aligned":
		r.Status = "ready"
		r.StatusLabel = "Ready"
		r.Tone = "pass"
		r.Verdict = fmt.Sprintf("Negotiated %s (%s) with a verified certificate chain.", r.TLS.NegotiatedGroup, r.TLS.NegotiatedGroupID)
		if r.TLS.CDNEdgeOnly {
			r.Verdict += fmt.Sprintf(" %s edge only; verify origin and internal services separately.", r.TLS.EdgeProvider)
		}
	case (grade == "A+" || grade == "A") && public && !r.Certificates.MeetsMar2027SC081:
		r.Status, r.StatusLabel, r.Tone = "partial", "Renewal needed", "warn"
		r.Verdict = "Key exchange is ready. Plan shorter certificate lifetimes for future public renewals."
	case grade == "A+" || grade == "A" || grade == "B" || grade == "C":
		r.Status = "partial"
		r.StatusLabel = "Partial"
		r.Tone = "warn"
		r.Verdict = fmt.Sprintf("Partial post-quantum readiness (%d/100): review the findings below.", total)
	case r.TLS.IsPQHybrid || r.TLS.PQCLevel == "pure_mlkem":
		r.Status = "vulnerable"
		r.StatusLabel = "Hygiene failure"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("Negotiates %s, but critical protocol hygiene or certificate issues capped the score at %d/100.", r.TLS.NegotiatedGroup, total)
	default:
		r.Status = "vulnerable"
		r.StatusLabel = "Vulnerable"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("The observed %s session used classical %s. Recorded traffic is at risk.", r.TLS.Protocol, nonEmpty(r.TLS.NegotiatedGroup, "key exchange"))
	}

	if p256Renewal {
		r.Verdict += fmt.Sprintf(" The certificate expires %s, before the %s cutoff. For affected public trust paths, the next one must not use a P-256 CA.", leafExpiry, cutoffDate)
	}

	if len(fixActions) > 0 {
		r.FixGoal = strings.Join(fixActions, " and ")
	} else {
		r.FixGoal = "audit CDN-to-origin TLS, internal services, SSH, email MX, and application signing and key wrapping"
	}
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
	if !r.TLS.Reachable {
		for _, name := range []string{"commercial_nist", "eu_uk_au", "us_cnsa2"} {
			profiles[name] = ComplianceVerdict{Status: "inconclusive", Summary: "TLS handshake incomplete. Verify connectivity and retry."}
		}
		return profiles
	}
	cleanTLS := !r.TLS.SplitRolloutDetected && r.TLS.Protocol == "TLSv1.3" &&
		!r.TLS.TLS10Accepted &&
		!r.TLS.TLS11Accepted &&
		!r.TLS.StaticRSAAccepted &&
		!r.TLS.MiddleboxMTUDrop
	cleanHygiene := cleanTLS && (r.TLS.ClassicalTLS13FallbackOK || r.TLS.inconclusive(CheckClassicalTLS13Fallback))
	trusted := r.Certificates.Verified && len(r.Certificates.WeakSignatureAlgorithms) == 0
	cleanCert := trusted && (r.Certificates.PrivatePKI || (!r.Certificates.HasP256CA && r.Certificates.MeetsMar2027SC081))

	// 1. Commercial Web (NIST IR 8547 final, 27 Oct 2026 + post-March 2027 browser & SC-081 rules)
	switch {
	case r.TLS.SplitRolloutDetected:
		profiles["commercial_nist"] = ComplianceVerdict{Status: "action_required", Summary: "Key exchange differs across sampled addresses. Verify each endpoint."}
	case !cleanCert:
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "Resolve the certificate findings and verify the intended trust path and renewal policy.",
		}
	case r.TLS.IsBrowserDefaultPQ && cleanHygiene && unconfirmed:
		profiles["commercial_nist"] = inconclusiveVerdict(r)
	case r.TLS.IsBrowserDefaultPQ && cleanHygiene:
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "aligned",
			Summary: "Hybrid ML-KEM-768 is active with a verified chain. Check the renewal policy for the intended clients.",
		}
	case r.TLS.IsBrowserDefaultPQ:
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "Hybrid ML-KEM-768 is active. Review the remaining TLS protocol and compatibility findings.",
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
	// draft-becker-cnsa2-tls-profile-07 §7.2.1 specifies standalone 0x0202.
	// A Category 5 hybrid is an interim migration signal only.
	standalone := r.TLS.NegotiatedGroup == "MLKEM1024" || hasSupportedGroup(r.TLS.SupportedPQGroups, "MLKEM1024")
	hasCat5 := standalone || hasSupportedGroup(r.TLS.SupportedPQGroups, "SecP384r1MLKEM1024")
	cat5Unknown := !standalone && (r.TLS.inconclusive(CheckPQGroupPrefix+"MLKEM1024") || !hasCat5 && r.TLS.inconclusive(CheckPQGroupPrefix+"SecP384r1MLKEM1024"))
	// A strict CNSA endpoint can intentionally reject classical clients.
	base := cleanTLS && trusted && r.Certificates.InterimStrengthOK
	unknownTLS := r.TLS.inconclusive(CheckTLS10) || r.TLS.inconclusive(CheckTLS11) || r.TLS.inconclusive(CheckStaticRSA) || r.TLS.inconclusive(CheckPQClientHelloDrop)
	switch {
	case (hasCat5 || cat5Unknown) && base && (unknownTLS || cat5Unknown):
		profiles["us_cnsa2"] = inconclusiveVerdict(r)
	case hasCat5 && base:
		summary := "The P-384 hybrid includes ML-KEM-1024. The CNSA 2.0 TLS draft calls for standalone MLKEM1024 (0x0202)."
		if standalone {
			summary = "Standalone MLKEM1024 is supported. Verify its use with TLS_AES_256_GCM_SHA384 and ML-DSA-87 under the CNSA 2.0 TLS draft."
		}
		profiles["us_cnsa2"] = ComplianceVerdict{Status: "interim", Summary: summary}
	default:
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "The CNSA 2.0 TLS draft specifies standalone MLKEM1024 (0x0202), TLS_AES_256_GCM_SHA384 and ML-DSA-87.",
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
	return leaf.KeyDescription() + " leaf"
}

func (c CertSummary) KeyDescription() string {
	if strings.HasPrefix(c.KeyBitsOrCurve, c.PublicKeyAlgorithm+"-") || c.KeyBitsOrCurve == c.PublicKeyAlgorithm {
		return c.KeyBitsOrCurve
	}
	return strings.TrimSpace(c.PublicKeyAlgorithm + " " + c.KeyBitsOrCurve)
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
