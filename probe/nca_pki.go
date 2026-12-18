package probe

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (a *NCAAssessment) certificates(c CertificateResult) {
	trust, observed := review, "Local trust path unavailable"
	if c.Verified {
		trust, observed = pass, "Trusted by checker"
	}
	a.add("PKI operator", "", NCACheck{"Local X.509 path", "5-1-8", observed, trust, trust,
		"Verify the intended trust store, authentication, hash strength, CRLs and revocation checks separately."})
	// Paths can share a leaf or intermediate. Retain conflicting observations even
	// when the browser-oriented display prefers a different chain.
	seen := map[CertSummary]bool{}
	root := false
	path := func(name string, chain []CertSummary, verified bool) {
		for i, cert := range chain {
			if seen[cert] {
				continue
			}
			seen[cert] = true
			root = root || cert.Role == "root"
			item := fmt.Sprintf("%s %d · %s", name, i+1, cert.Role)
			kind, owner := "CA", "Certificate authority"
			if cert.Role == "leaf" {
				kind, owner = "Leaf certificate", "PKI operator"
			}
			m, h := certificateKey(cert)
			key := nonEmpty(cert.KeyBitsOrCurve, cert.PublicKeyAlgorithm)
			if cert.Subject != "" {
				key += " · " + cert.Subject
			}
			a.add(owner, kind+" keys", NCACheck{item + " key", "5-1-1–6", key, m, h,
				"Check listed curves, §2-4 restrictions and RSA minima (4096 bits for roots, 3072 otherwise). PQ root keys need Advanced parameters."})
			m, h = signatureLevels(cert.SignatureAlgorithm)
			if cert.Role == "root" {
				m = h
			}
			// Path validation does not establish a trust anchor's self-signature
			// or verify certificates supplied outside the validated paths.
			if !verified || cert.Role == "root" {
				if m == pass {
					m = review
				}
				if h == pass {
					h = review
				}
			}
			signature := nonEmpty(cert.SignatureAlgorithm, "Unknown")
			if cert.Issuer != "" {
				signature += " · issuer " + cert.Issuer
			}
			a.add("Certificate authority", "CA signatures", NCACheck{item + " CA signature algorithm", "5-1-7", signature, m, h,
				"Verify the issuer's PQ signature and parameters on this certificate. Reissue classical signatures. ML-DSA-44 needs footnote 10 evidence."})
			m, h = certificateTerm(cert)
			a.add(owner, kind+" validity", NCACheck{item + " validity", "5-2", cert.NotBefore + " to " + cert.NotAfter, m, h,
				"Cap root validity at 20 years, intermediates at 5 and leaf certificates at 2 (Moderate) or 1 (Advanced)."})
		}
	}
	path("Certificate", c.Chain, c.Verified)
	for i, chain := range c.AlternateChains {
		path(fmt.Sprintf("Alternate %d ·", i+1), chain, c.Verified)
	}
	path("Presented", c.PresentedChain, false)
	if !root || !c.Verified {
		a.add("PKI operator", "", NCACheck{"Trust anchor", "5-1", "Trusted root unconfirmed", missing, missing, "Supply the full trusted path including the root and verify every signature."})
	}
}

func signatureLevels(name string) (string, string) {
	switch name {
	case "ML-DSA-44":
		return review, review
	case "ML-DSA-65", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
		"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f":
		return pass, fail
	case "ML-DSA-87", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f":
		return pass, pass
	case "MD5-RSA", "SHA1-RSA", "SHA256-RSA", "SHA384-RSA", "SHA512-RSA",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS", "DSA-SHA1", "DSA-SHA256",
		"ECDSA-SHA1", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "Ed25519":
		return fail, fail
	}
	return unknown, unknown
}

func certificateKey(c CertSummary) (string, string) {
	switch c.PublicKeyAlgorithm {
	case "ML-DSA", "SLH-DSA":
		m, h := signatureLevels(c.KeyBitsOrCurve)
		if c.Role == "root" {
			m = h
		}
		return m, h
	case "ECDSA":
		switch c.KeyBitsOrCurve {
		case "P-384":
			return pass, review
		case "P-521":
			return pass, pass
		case "P-256", "P-224":
			return fail, fail
		}
	case "Ed25519":
		return fail, fail
	case "RSA":
		bits, err := strconv.Atoi(strings.TrimPrefix(c.KeyBitsOrCurve, "RSA-"))
		if err != nil {
			return unknown, unknown
		}
		if bits < 3072 || (c.Role == "root" && bits < 4096) {
			return fail, fail
		}
		// §5 lists CA keys but §2-4-1 excludes general Advanced RSA use.
		if c.Role == "leaf" {
			return pass, fail
		}
		return pass, review
	}
	return unknown, unknown
}

func certificateTerm(c CertSummary) (string, string) {
	from, e1 := time.Parse(time.RFC3339, c.NotBefore)
	to, e2 := time.Parse(time.RFC3339, c.NotAfter)
	if e1 != nil || e2 != nil || !to.After(from) {
		return unknown, unknown
	}
	within := func(years int) string {
		limit := from.AddDate(years, 0, 0)
		// AddDate normalizes a missing 29 February to 1 March. Flag the
		// ambiguous anniversary day rather than granting an extra day.
		if to.After(limit) {
			return fail
		}
		if limit.Month() != from.Month() && to.After(limit.AddDate(0, 0, -1)) {
			return review
		}
		return pass
	}
	switch c.Role {
	case "root":
		return within(20), within(20)
	case "intermediate":
		return within(5), within(5)
	case "leaf":
		return within(2), within(1)
	}
	return unknown, unknown
}
