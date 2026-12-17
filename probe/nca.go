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

func (a *NCAAssessment) add(item, clause, observed, moderate, advanced, action string) {
	a.Checks = append(a.Checks, NCACheck{item, clause, observed, moderate, advanced, action})
}

func assessNCA(r *Report) {
	a := &NCAAssessment{Edition: "NCS-2:2026", Revision: 2,
		Scope: "Sampled connections only. Confirm the target level, enabled options and private controls with the owner. No certification."}
	if r.Mode != "ssh" {
		a.Scope += " Up to four TLS addresses, two mail hosts and advertised HTTP/3. Certificate details cover the primary TLS path and available alternatives. Verify the origin separately."
		a.web(r)
	}
	if r.SSH != nil || r.Mode == "ssh" {
		a.ssh(r.SSH)
	}
	a.add("Owner evidence", "1-2, 2–3, 4-1, 6–8", "Local review required", missing, missing,
		"Owner — verify scope, code, other protocols, key protection and lifetime, revocation, randomness and any QKD in /guides/nca.md. Advanced excludes software key modules.")
	r.NCA = a
	if r.ComplianceProfiles == nil {
		r.ComplianceProfiles = make(map[string]ComplianceVerdict)
	}
	for _, level := range []string{"moderate", "advanced"} {
		gaps := 0
		for _, c := range a.Checks {
			status := c.Moderate
			if level == "advanced" {
				status = c.Advanced
			}
			if status == fail {
				gaps++
			}
		}
		verdict := ComplianceVerdict{Status: "incomplete", Summary: "No confirmed gaps in sampled evidence. Owner review remains open."}
		if gaps > 0 {
			verdict = ComplianceVerdict{Status: "action_required", Summary: fmt.Sprintf("%d failed in the sample. Owner review remains open.", gaps)}
		} else if (r.Mode == "ssh" && (r.SSH == nil || r.SSH.NegotiatedKEX == "")) || (r.Mode != "ssh" && !r.TLS.Reachable) {
			verdict.Summary = "No completed primary handshake. Evidence is incomplete."
		}
		r.ComplianceProfiles["nca_"+level] = verdict
	}
}

func (a *NCAAssessment) web(r *Report) {
	t := r.TLS
	if !t.Reachable {
		a.add("TLS and certificates", "4-3, 5", "No completed handshake", unknown, unknown, "Service owner — verify availability and obtain the chain locally.")
	} else {
		name := "TLS"
		for _, ip := range t.IPResults {
			if ip.Primary {
				name += " " + ip.IP
			}
		}
		if t.UsedClassicalFallback {
			a.add(name+" default", "4-1", "Only fallback completed", unknown, unknown, "Service owner — verify the default client and server configuration.")
			name += " fallback"
		}
		a.connection(name, t.Protocol, t.CipherSuite, t.NegotiatedGroup)
		for _, g := range t.SupportedPQGroups {
			if g.Supported && !g.Inconclusive && g.Name != t.NegotiatedGroup {
				a.connection("TLS optional "+g.Name, "TLSv1.3", g.CipherSuite, g.Name)
			}
		}
		for _, ip := range t.IPResults {
			if ip.Primary {
				continue
			}
			a.connection("TLS "+ip.IP, ip.Protocol, ip.CipherSuite, ip.NegotiatedGroup)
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
			a.add("Other accepted options", "4-1, 4-3-2", strings.Join(legacy, ", "), fail, fail, "TLS owner — remove unlisted options and verify the effective allowlist.")
		}
		if len(t.InconclusiveChecks) > 0 {
			a.add("TLS evidence", "4-3", strings.Join(t.InconclusiveChecks, ", "), unknown, unknown, "TLS owner — resolve timeouts before relying on these results.")
		}
		// A successful fallback that supplied the primary result is already covered above.
		if f := t.ClassicalTLS13Fallback; f != nil && !t.UsedClassicalFallback {
			a.connection("TLS 1.3 fallback", "TLSv1.3", f.CipherSuite, f.NegotiatedGroup)
		}
		if f := t.ClassicalTLS12; f != nil && !(t.UsedClassicalFallback && t.Protocol == "TLSv1.2") {
			a.connection("TLS 1.2 fallback", "TLSv1.2", f.CipherSuite, f.NegotiatedGroup)
		}
		a.add("Downgrade protection", "4-3-2", "Effective policy unavailable", missing, missing, "TLS owner — verify every enabled version and suite, downgrade controls and HSTS where applicable.")
		a.certificates(r.Certificates)
	}
	var skipped []string
	if h := r.HTTP3; h != nil && h.Advertised {
		if h.Error != "" || !h.Reachable {
			a.add("HTTP/3 default", "4-1", "Handshake incomplete", unknown, unknown, "Edge owner — confirm the default QUIC configuration.")
		}
		if h.Reachable {
			label := "HTTP/3"
			if h.Error != "" {
				label += " fallback"
			}
			a.connection(label, "TLSv1.3", h.CipherSuite, h.NegotiatedGroup)
			if f := h.ClassicalFallback; f != nil && h.Error == "" {
				a.connection("HTTP/3 fallback", "TLSv1.3", f.CipherSuite, f.NegotiatedGroup)
			} else if h.ClassicalFallbackInconclusive {
				a.add("HTTP/3 fallback", "4-3", "Handshake incomplete", unknown, unknown, "Edge owner — verify the QUIC fallback configuration.")
			}
		}
	} else {
		skipped = append(skipped, "HTTP/3")
	}
	if mx := r.EmailMX; mx != nil && len(mx.Hosts) > 0 {
		for _, h := range mx.Hosts {
			a.connection("MX "+h.Host, h.Protocol, h.CipherSuite, h.NegotiatedGroup)
			if h.HasP256CA {
				a.add("MX "+h.Host+" CA", "5-1", "P-256", fail, fail, "Mail owner — obtain a chain using listed CA keys and verify all issuer signatures.")
			}
		}
	} else if mx != nil && mx.Error != "" {
		a.add("MX", "4-3", "Mail lookup unconfirmed", unknown, unknown, "Mail owner — confirm mail routing and transport protection.")
	} else {
		skipped = append(skipped, "MX")
	}
	if r.SSH == nil {
		skipped = append(skipped, "SSH")
	}
	if d := r.DNSSEC; d != nil && d.Checked {
		state := review
		if d.Error != "" {
			state = unknown
		}
		a.add("DNSSEC", "4-4", "DNSKEY: "+nonEmpty(strings.Join(d.Algorithms, ", "), "unconfirmed"), state, state,
			"DNS owner — verify actual zone signatures (P-384/SHA-384 or Ed448), message authentication and §4-1. DNSKEY and DS alone cannot prove use.")
	} else {
		skipped = append(skipped, "DNSSEC")
	}
	if o := r.OIDC; o != nil && (o.Discovered || o.Error != "") {
		state := review
		if o.Error != "" || len(o.KeyAlgorithms) == 0 {
			state = unknown
		}
		a.add("OIDC", "3-8, 4-1", "JWKS: "+nonEmpty(strings.Join(o.KeyAlgorithms, ", "), "unconfirmed"), state, state, "Identity owner — verify actual token signatures, validation and rotation locally. Published keys alone are insufficient.")
	} else {
		skipped = append(skipped, "OIDC")
	}
	if len(skipped) > 0 {
		a.add("Outside sample", "4-1", strings.Join(skipped, ", "), missing, missing, "Owner — confirm applicability and obtain evidence for services in use.")
	}
}

func (a *NCAAssessment) connection(name, version, suite, group string) {
	if version == "" {
		a.add(name, "4-3", "TLS unconfirmed", unknown, unknown, "Service owner — confirm transport protection locally.")
		return
	}
	m, h := tlsSuite(version, suite)
	action := "TLS owner — verify the negotiated suite against the target list. Prefer TLS 1.3 with AES-256-GCM or ChaCha20-Poly1305."
	if version == "TLSv1.2" {
		action = "TLS owner — verify legacy need, §4-1 quantum safety, Encrypt-then-MAC for CBC and the Advanced CA restriction for RSA."
	}
	a.add(name+" suite", "4-3-1, 4-3-3–6", version+" "+suite, m, h, action)
	a.group(name, group)
}

func (a *NCAAssessment) group(name, group string) {
	m, h := unknown, unknown
	action := "TLS owner — verify an approved hybrid, both components and the combiner. Standalone ML-KEM and X25519 or P-256 hybrids do not satisfy §2-5-2."
	switch group {
	case "SecP384r1MLKEM1024":
		m, h = pass, review
		action = "TLS owner — confirm the combiner. For Advanced document why the other approved curves are infeasible and assess residual risk (footnote 8)."
	case "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024", "X25519", "P-256":
		m, h = fail, fail
	case "P-384", "P-521":
		m, h = review, review
		action = "TLS owner — establish whether a separate quantum-safe scheme protects this classical path under §2-5-1."
	}
	a.add(name+" group", "2-4-3, 2-5-1–3", nonEmpty(group, "Unknown"), m, h, action)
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
	if s == nil || s.NegotiatedKEX == "" {
		a.add("SSH", "4-5", "No completed key exchange", unknown, unknown, "SSH owner — obtain the negotiated algorithms and effective configuration.")
		return
	}
	a.add("SSH version", "4-5-1", "SSH-2 handshake", pass, pass, "SSH owner — allow only SSH-2.")
	a.sshAlgorithms("SSH", SSHAlgorithms{s.NegotiatedKEX, s.HostKeyAlgorithm, s.ReadCipher, s.WriteCipher})
	if s.ClassicalFallback != nil {
		a.sshAlgorithms("SSH fallback", *s.ClassicalFallback)
	} else if s.ClassicalFallbackInconclusive {
		a.add("SSH fallback", "4-5", "No completed fallback exchange", unknown, unknown, "SSH owner — confirm the fallback algorithms locally.")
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
	a.add(name+" key exchange", "4-5-3, 4-1", s.NegotiatedKEX, m, h, "SSH owner — check the exact SSH list and reconcile listed exceptions with §2-5 hybrid rules and footnotes 8 and 10.")
	m, h = listed(s.HostKeyAlgorithm, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-ed448")
	if strings.HasSuffix(s.HostKeyAlgorithm, "-cert-v01@openssh.com") {
		m, h = review, review
	}
	a.add(name+" host key", "4-5-2", nonEmpty(s.HostKeyAlgorithm, "Unknown"), m, h, "SSH owner — verify listed host and user key types and assess quantum safety separately.")
	cipher := func(direction, value string) {
		m, h := listed(value, "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com")
		a.add(name+" "+direction, "4-5-4", nonEmpty(value, "Unknown"), m, h, "SSH owner — confirm listed authenticated encryption in both directions.")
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
