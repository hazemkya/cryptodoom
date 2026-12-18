package probe

import (
	"fmt"
	"slices"
	"strings"
)

// Both levels share the same evidence. A pass applies only to one observation.
// See public/guides/nca.md for the local controls and interpretation decisions.
type NCAAssessment struct {
	Edition  string     `json:"edition"`
	Revision int        `json:"revision"`
	Scope    string     `json:"scope"`
	Checks   []NCACheck `json:"checks"`
	Groups   []NCAGroup `json:"groups"`
}

// Checks are zero-based indices into the original evidence, in observation order.
type NCAGroup struct {
	Owner  string `json:"owner"`
	Issue  string `json:"issue"`
	Checks []int  `json:"checks"`
}

type NCACheck struct {
	Item     string `json:"item"`
	Clause   string `json:"clause"`
	Observed string `json:"observed"`
	Moderate string `json:"moderate"`
	Advanced string `json:"advanced"`
	Action   string `json:"action"`
}

const (
	pass    = "pass"
	fail    = "fail"
	review  = "review"
	unknown = "inconclusive"
	missing = "not_assessed"
)

func (a *NCAAssessment) add(owner, issue string, check NCACheck) {
	if issue == "" {
		issue = check.Item
	}
	index := len(a.Checks)
	a.Checks = append(a.Checks, check)
	for i := range a.Groups {
		g := &a.Groups[i]
		if g.Owner == owner && g.Issue == issue {
			g.Checks = append(g.Checks, index)
			return
		}
	}
	a.Groups = append(a.Groups, NCAGroup{owner, issue, []int{index}})
}

func assessNCA(r *Report) {
	a := &NCAAssessment{Edition: "NCS-2:2026", Revision: 5,
		Scope: "Sampled connections only. Confirm the target level, enabled options and private controls with the owner. No certification."}
	if r.Mode != "ssh" {
		a.Scope += " Up to four TLS addresses, two mail hosts and advertised HTTP/3. Certificate paths for the primary TLS connection can include roots from the checker's trust store. Verify the origin separately."
		if r.TLS.EdgeProvider != "" {
			a.Scope += " " + r.TLS.EdgeProvider + " detected on primary HTTPS. Confirm the operator for each endpoint."
		}
		if r.Scope != "" {
			a.Scope += " " + r.Scope
		}
		a.web(r)
	}
	if r.SSH != nil || r.Mode == "ssh" {
		a.ssh(r.SSH)
	}
	a.add("Service owner", "", NCACheck{"Owner evidence", "1-2, 2–3, 4-1, 6–8", "Local review required", missing, missing,
		"Verify scope, code, other protocols, key protection and lifetime, revocation, randomness and any QKD in /guides/nca.md. Advanced excludes software key modules."})
	r.NCA = a
	if r.ComplianceProfiles == nil {
		r.ComplianceProfiles = make(map[string]ComplianceVerdict)
	}
	for _, level := range []string{"moderate", "advanced"} {
		issues, failures := 0, 0
		for _, group := range a.Groups {
			before := failures
			for _, index := range group.Checks {
				c := a.Checks[index]
				if (level == "moderate" && c.Moderate == fail) || (level == "advanced" && c.Advanced == fail) {
					failures++
				}
			}
			if failures > before {
				issues++
			}
		}
		verdict := ComplianceVerdict{Status: "incomplete", Summary: "No confirmed gaps in sampled evidence. Owner review remains open."}
		if issues > 0 {
			count := func(n int, noun string) string {
				if n != 1 {
					noun += "s"
				}
				return fmt.Sprintf("%d %s", n, noun)
			}
			verdict = ComplianceVerdict{Status: "action_required", Summary: count(issues, "issue") + " across " + count(failures, "failed check") + ". Owner review remains open."}
		} else if (r.Mode == "ssh" && (r.SSH == nil || r.SSH.NegotiatedKEX == "")) || (r.Mode != "ssh" && !r.TLS.Reachable) {
			verdict.Summary = "No completed primary handshake. Evidence is incomplete."
		}
		r.ComplianceProfiles["nca_"+level] = verdict
	}
}

func (a *NCAAssessment) web(r *Report) {
	t := r.TLS
	const owner = "TLS operator"
	if !t.Reachable {
		a.add(owner, "", NCACheck{"TLS and certificates", "4-3, 5", "No completed handshake", unknown, unknown, "Verify availability and obtain the chain locally."})
	} else {
		name := "TLS"
		for _, ip := range t.IPResults {
			if ip.Primary {
				name += " " + ip.IP
			}
		}
		if t.UsedClassicalFallback {
			a.add(owner, "", NCACheck{name + " default", "4-1", "Only fallback completed", unknown, unknown, "Verify the default client and server configuration."})
			name += " fallback"
		}
		a.connection(owner, name, t.Protocol, t.CipherSuite, t.NegotiatedGroup)
		for _, g := range t.SupportedPQGroups {
			if g.Supported && !g.Inconclusive && g.Name != t.NegotiatedGroup {
				a.connection(owner, "TLS optional "+g.Name, "TLSv1.3", g.CipherSuite, g.Name)
			}
		}
		for _, ip := range t.IPResults {
			if ip.Primary {
				continue
			}
			a.connection(owner, "TLS "+ip.IP, ip.Protocol, ip.CipherSuite, ip.NegotiatedGroup)
		}
		var legacy []string
		if t.TLS10Accepted {
			legacy = append(legacy, "TLS 1.0")
		}
		if t.TLS11Accepted {
			legacy = append(legacy, "TLS 1.1")
		}
		if t.StaticRSAAccepted {
			legacy = append(legacy, "static RSA")
		}
		if t.DraftKyberAccepted {
			legacy = append(legacy, "draft Kyber")
		}
		if len(legacy) > 0 {
			a.add(owner, "", NCACheck{"Other accepted options", "4-1, 4-3-2", strings.Join(legacy, ", "), fail, fail, "Remove unlisted options and verify the effective allowlist."})
		}
		if len(t.InconclusiveChecks) > 0 {
			a.add(owner, "", NCACheck{"TLS evidence", "4-3", strings.Join(t.InconclusiveChecks, ", "), unknown, unknown, "Resolve timeouts before relying on these results."})
		}
		// A successful fallback that supplied the primary result is already covered above.
		if f := t.ClassicalTLS13Fallback; f != nil && !t.UsedClassicalFallback {
			a.connection(owner, "TLS 1.3 fallback", "TLSv1.3", f.CipherSuite, f.NegotiatedGroup)
		}
		if f := t.ClassicalTLS12; f != nil && t.Protocol != "TLSv1.2" {
			a.connection(owner, "TLS 1.2 fallback", "TLSv1.2", f.CipherSuite, f.NegotiatedGroup)
		}
		a.add(owner, "", NCACheck{"Downgrade protection", "4-3-2", "Effective policy unavailable", missing, missing, "Verify every enabled version and suite, downgrade controls and HSTS where applicable."})
		a.certificates(r.Certificates)
	}
	var skipped []string
	if h := r.HTTP3; h != nil && h.Advertised {
		if h.Error != "" || !h.Reachable {
			a.add(owner, "", NCACheck{"HTTP/3 default", "4-1", "Handshake incomplete", unknown, unknown, "Confirm the default QUIC configuration."})
		}
		if h.Reachable {
			label := "HTTP/3"
			if h.Error != "" {
				label += " fallback"
			}
			a.connection(owner, label, "TLSv1.3", h.CipherSuite, h.NegotiatedGroup)
			if f := h.ClassicalFallback; f != nil && h.Error == "" {
				a.connection(owner, "HTTP/3 fallback", "TLSv1.3", f.CipherSuite, f.NegotiatedGroup)
			} else if h.ClassicalFallbackInconclusive {
				a.add(owner, "", NCACheck{"HTTP/3 fallback", "4-3", "Handshake incomplete", unknown, unknown, "Verify the QUIC fallback configuration."})
			}
		}
	} else {
		skipped = append(skipped, "HTTP/3")
	}
	if mx := r.EmailMX; mx != nil && len(mx.Hosts) > 0 {
		for _, h := range mx.Hosts {
			if mx.Port25Blocked && !h.Reachable {
				a.add("Mail operator", "TLS availability", NCACheck{"MX " + h.Host, "4-3", "Port 25 timed out", unknown, unknown, "Confirm STARTTLS locally from a network with mail access."})
			} else if h.Reachable && h.Error == "" && !h.STARTTLS && h.Protocol == "" {
				a.add("Mail operator", "TLS availability", NCACheck{"MX " + h.Host, "4-1, 4-3", "STARTTLS not offered", review, review, "Confirm the required protection for this mail route and how it is enforced."})
			} else {
				a.connection("Mail operator", "MX "+h.Host, h.Protocol, h.CipherSuite, h.NegotiatedGroup)
			}
			if h.HasP256CA {
				a.add("Mail operator", "Mail CA keys", NCACheck{"MX " + h.Host + " CA", "5-1", "P-256", fail, fail, "Obtain a chain using listed CA keys and verify all issuer signatures."})
			}
		}
	} else if mx != nil && mx.Error != "" {
		a.add("Mail operator", "", NCACheck{"MX", "4-3", "Mail lookup unconfirmed", unknown, unknown, "Confirm mail routing and transport protection."})
	} else {
		skipped = append(skipped, "MX")
	}
	if r.SSH == nil {
		skipped = append(skipped, "SSH")
	}
	if d := r.DNSSEC; d != nil && d.Checked {
		state, observed := review, "DNSKEY: "+nonEmpty(strings.Join(d.Algorithms, ", "), "unconfirmed")
		if d.Error != "" {
			state = unknown
		} else if !d.Signed {
			observed = "No DNSKEY or DS observed"
		}
		a.add("DNS operator", "", NCACheck{"DNSSEC", "4-4", observed, state, state,
			"Verify actual zone signatures (P-384/SHA-384 or Ed448), message authentication and §4-1. DNSKEY and DS alone cannot prove use."})
	} else {
		skipped = append(skipped, "DNSSEC")
	}
	if o := r.OIDC; o != nil && (o.Discovered || o.Error != "") {
		state := review
		if o.Error != "" || o.UnconfirmedKeys > 0 || len(o.KeyAlgorithms) == 0 {
			state = unknown
		}
		a.add("Identity provider", "", NCACheck{"OIDC", "3-8, 4-1", "JWKS: " + nonEmpty(strings.Join(o.KeyAlgorithms, ", "), "unconfirmed"), state, state, "Verify actual token signatures, validation and rotation locally. Published keys alone are insufficient."})
	} else {
		skipped = append(skipped, "OIDC")
	}
	if len(skipped) > 0 {
		a.add("Service owner", "", NCACheck{"Outside sample", "4-1", strings.Join(skipped, ", "), missing, missing, "Confirm applicability and obtain evidence for services in use."})
	}
}

func (a *NCAAssessment) connection(owner, name, version, suite, group string) {
	if version == "" {
		a.add(owner, "TLS availability", NCACheck{name, "4-3", "TLS unconfirmed", unknown, unknown, "Confirm transport protection locally."})
		return
	}
	m, h := tlsSuite(version, suite)
	action := "Verify the negotiated suite against the target list. Prefer TLS 1.3 with AES-256-GCM or ChaCha20-Poly1305."
	if version == "TLSv1.2" {
		action = "For TLS 1.2, verify legacy need, §4-1 quantum safety, Encrypt-then-MAC for CBC and the Advanced CA restriction for RSA."
	}
	a.add(owner, "TLS cipher suites", NCACheck{name + " suite", "4-3-1, 4-3-3–6", version + " " + suite, m, h, action})
	a.group(owner, name, group)
}

func (a *NCAAssessment) group(owner, name, group string) {
	m, h := unknown, unknown
	action := "Verify an approved hybrid, both components and the combiner. Standalone ML-KEM and X25519 or P-256 hybrids do not satisfy §2-5-2."
	switch group {
	case "SecP384r1MLKEM1024":
		m, h = pass, review
		action = "Confirm the combiner. For Advanced document why the other approved curves are infeasible and assess residual risk (footnote 8)."
	case "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024", "X25519", "P-256":
		m, h = fail, fail
	case "P-384", "P-521":
		m, h = review, review
		action = "Establish whether a separate quantum-safe scheme protects this classical path under §2-5-1."
	}
	a.add(owner, "Key exchange · "+nonEmpty(group, "Unknown"), NCACheck{name + " group", "2-4-3, 2-5-1–3", nonEmpty(group, "Unknown"), m, h, action})
}

// §1-2 permits an Advanced component at Moderate. TLS 1.2 has additional
// conditions even when its suite is listed. A sample never proves exclusivity.
func tlsSuite(version, suite string) (string, string) {
	if suite == "" || strings.HasPrefix(suite, "0x") {
		return unknown, unknown
	}
	switch version {
	case "TLSv1.3":
		switch suite {
		case "TLS_AES_128_GCM_SHA256":
			return pass, fail
		case "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256":
			return pass, pass
		}
	case "TLSv1.2":
		switch suite {
		case "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
			"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
			"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":
			return review, fail
		case "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
			"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":
			return review, review
		}
	case "TLSv1.0", "TLSv1.1":
		return fail, fail
	default:
		return unknown, unknown
	}
	return fail, fail
}

func (a *NCAAssessment) ssh(s *SSHResult) {
	if s != nil {
		if options := slices.Concat(s.WeakAlgorithms, s.LegacyExperimentalDrafts); len(options) > 0 {
			a.add("SSH operator", "", NCACheck{"Advertised SSH options outside the lists", "4-5-2, 4-5-3", strings.Join(options, ", "), fail, fail,
				"Remove unlisted options from the effective configuration. This check covers the advertised list only."})
		}
	}
	if s == nil || s.NegotiatedKEX == "" {
		a.add("SSH operator", "", NCACheck{"SSH", "4-5", "No completed key exchange", unknown, unknown, "Obtain the negotiated algorithms and effective configuration."})
		return
	}
	a.add("SSH operator", "", NCACheck{"SSH version", "4-5-1", "SSH-2 observed", review, review, "Confirm the effective configuration allows only SSH-2."})
	a.sshAlgorithms("SSH", SSHAlgorithms{s.NegotiatedKEX, s.HostKeyAlgorithm, s.ReadCipher, s.WriteCipher})
	if s.ClassicalFallback != nil {
		a.sshAlgorithms("SSH fallback", *s.ClassicalFallback)
	} else if s.ClassicalFallbackInconclusive {
		a.add("SSH operator", "", NCACheck{"SSH fallback", "4-5", "No completed fallback exchange", unknown, unknown, "Confirm the fallback algorithms locally."})
	}
}

func (a *NCAAssessment) sshAlgorithms(name string, s SSHAlgorithms) {
	// A protocol listing does not settle the independent §4-1-2 requirement.
	m, h := fail, fail
	switch s.NegotiatedKEX {
	case "mlkem768nistp256-sha256", "mlkem768x25519-sha256", "mlkem512-sha256", "mlkem768-sha256", "ecdh-sha2-nistp384":
		m = review
	case "ecdh-sha2-nistp521", "curve448-sha512", "mlkem1024-sha384":
		m, h = review, review
	case "mlkem1024nistp384-sha384":
		m, h = pass, review
	}
	a.add("SSH operator", "SSH key exchange", NCACheck{name + " key exchange", "4-5-3, 4-1", s.NegotiatedKEX, m, h, "Check the exact SSH list and reconcile listed exceptions with §2-5 hybrid rules and footnotes 8 and 10."})
	m, h = listed(s.HostKeyAlgorithm, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed448")
	if strings.HasSuffix(s.HostKeyAlgorithm, "-cert-v01@openssh.com") {
		m, h = review, review
	}
	a.add("SSH operator", "SSH host keys", NCACheck{name + " host key", "4-5-2", nonEmpty(s.HostKeyAlgorithm, "Unknown"), m, h, "Verify listed host and user key types and assess quantum safety separately."})
	cipher := func(direction, value string) {
		m, h := listed(value, "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com")
		a.add("SSH operator", "SSH ciphers", NCACheck{name + " " + direction, "4-5-4", nonEmpty(value, "Unknown"), m, h, "Confirm listed authenticated encryption in both directions."})
	}
	if s.ReadCipher == s.WriteCipher {
		cipher("both directions", s.ReadCipher)
	} else {
		cipher("read", s.ReadCipher)
		cipher("write", s.WriteCipher)
	}
}

func listed(value, moderate string, advanced ...string) (string, string) {
	if value == "" {
		return unknown, unknown
	}
	if slices.Contains(advanced, value) {
		return pass, pass
	}
	if value == moderate {
		return pass, fail
	}
	return fail, fail
}
