package probe

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestPublishedSigningAlgorithms(t *testing.T) {
	for _, key := range []jwkEntry{
		{Kty: "AKP"}, {Kty: "AKP", Alg: "ML-DSA-test"}, {Kty: "RSA", Alg: "ML-DSA-65"},
		{Kty: "AKP", Alg: "ML-DSA-65", Use: "enc"}, {Kty: "AKP", Alg: "ML-DSA-65", KeyOps: []string{"encrypt"}},
	} {
		var r OIDCResult
		r.recordSigningKeys([]jwkEntry{key})
		if r.HasPQJWK || len(r.ClassicalOnlyKeys) != 0 || r.Error == "" {
			t.Fatalf("unconfirmed key classified as a signing algorithm: %+v", key)
		}
	}
	var r OIDCResult
	r.recordSigningKeys([]jwkEntry{{Kty: "AKP", Alg: "ML-DSA-65", Use: "sig"}, {Kty: "RSA", Alg: "RS256"}})
	if !r.HasPQJWK || len(r.ClassicalOnlyKeys) != 1 || r.Error != "" {
		t.Fatal(r)
	}
}

func TestLeafLifetimeIncludesPartialDays(t *testing.T) {
	start := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	for _, days := range []int{100, 200} {
		for _, extra := range []time.Duration{0, time.Second} {
			leaf := &x509.Certificate{NotBefore: start, NotAfter: start.Add(time.Duration(days)*24*time.Hour + extra)}
			c := summarizePaths([]*x509.Certificate{leaf}, nil, start)
			if c.MeetsMar2027SC081 != (days == 100 && extra == 0) || c.MeetsCurrentSC081 != (days < 200 || extra == 0) {
				t.Fatalf("%d days + %s reported as %d days", days, extra, c.LeafLifetimeDays)
			}
		}
	}
}

func TestEvidenceOptionalKEM(t *testing.T) {
	r := hybridTLSReport()
	r.TLS.SupportedPQGroups = []GroupProbe{{Name: "MLKEM1024", Supported: true}}
	r.TLS.DraftKyberAccepted = true
	r.TLS.recordKeyExchange(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519})
	scoreReport(r)
	if r.TLS.NegotiatedGroup != "X25519" || r.TLS.NegotiatedGroupID != "0x001D" || r.TLS.PQCLevel != "classical_only" ||
		r.TLS.IsPQHybrid || r.TLS.IsBrowserDefaultPQ || r.Breakdown.TrafficEncryption.Score != 15 ||
		!strings.Contains(r.Breakdown.TrafficEncryption.Detail, "separate capability check") {
		t.Fatalf("unexpected promotion of optional capability: %+v %+v", r.TLS, r.Breakdown)
	}
	r.TLS.recordKeyExchange(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024})
	scoreReport(r)
	if r.TLS.NegotiatedGroup != "MLKEM1024" || r.TLS.PQCLevel != "pure_mlkem" || r.Breakdown.TrafficEncryption.Score != 40 {
		t.Fatalf("missing negotiated standalone KEM: %+v %+v", r.TLS, r.Breakdown)
	}
}

func TestEvidenceSubjectAndIssuer(t *testing.T) {
	now := time.Now()
	classical, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	issue := func(subject string, key crypto.Signer, parent *x509.Certificate, issuer crypto.Signer) *x509.Certificate {
		t.Helper()
		c := &x509.Certificate{
			Subject: pkix.Name{CommonName: subject}, SerialNumber: big.NewInt(1),
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
			BasicConstraintsValid: true, IsCA: parent == nil, DNSNames: []string{"local.test"},
		}
		if c.IsCA {
			parent = c
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), issuer)
		if err != nil {
			t.Fatal(err)
		}
		c, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, tc := range []struct {
		name     string
		ca, leaf crypto.Signer
		pqIssuer bool
		score    int
	}{
		{"classical issuer, classical key", classical, classical, false, 96},
		{"classical issuer, PQ key", classical, pq, false, 96},
		{"PQ issuer, classical key", pq, classical, true, 96},
		{"PQ issuer, P-256 leaf below interim strength", pq, p256, true, 90},
		{"PQ issuer, PQ key", pq, pq, true, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := issue("CA", tc.ca, nil, tc.ca)
			leaf := issue("local.test", tc.leaf, root, tc.ca)
			roots := x509.NewCertPool()
			roots.AddCert(root)
			chains, err := leaf.Verify(x509.VerifyOptions{DNSName: "local.test", CurrentTime: now, Roots: roots})
			if err != nil {
				t.Fatal(err)
			}
			r := hybridTLSReport()
			r.Certificates = summarizePaths([]*x509.Certificate{leaf}, chains, now)
			c := r.Certificates
			scoreReport(r)
			if c.Leaf.IsPQ != tc.pqIssuer || c.HasPQSignature != tc.pqIssuer || r.Score != tc.score {
				t.Fatalf("got score %d and evidence %+v", r.Score, c)
			}
			if len(c.PresentedChain) != 1 || len(c.Chain) != 2 || c.Chain[1].Role != "root" {
				t.Fatalf("presentation and verified path merged: %+v", c)
			}
		})
	}
}

func TestEvidenceRootAndOtherPaths(t *testing.T) {
	leaf := &x509.Certificate{SignatureAlgorithm: x509.MLDSA65}
	anchor := &x509.Certificate{IsCA: true, SignatureAlgorithm: x509.ECDSAWithSHA384}
	other := &x509.Certificate{IsCA: true, SignatureAlgorithm: x509.MLDSA87, PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}}
	c := summarizePaths([]*x509.Certificate{leaf}, [][]*x509.Certificate{{leaf, other}, {leaf, anchor}}, time.Now())
	if c.HasPQSignature || len(c.AlternateChains) != 1 || !c.AlternateChains[0][1].IsP256CA || c.Chain[1].IsPQ {
		t.Fatalf("missing classical root or alternate path: %+v", c)
	}
	if c := summarizePaths([]*x509.Certificate{leaf}, nil, time.Now()); c.HasPQSignature {
		t.Fatal("an isolated leaf cannot establish the chain's signatures")
	}
}

func TestEvidenceSLHDSASignatureParameters(t *testing.T) {
	for id, want := range map[int]string{20: "SLH-DSA-SHA2-128s", 31: "SLH-DSA-SHAKE-256f", 32: "0"} {
		raw, err := asn1.Marshal(rawCertTBSSig{TBSCertificate: asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, id}}})
		if err != nil {
			t.Fatal(err)
		}
		c := summarizeCert(&x509.Certificate{Raw: raw}, "leaf")
		if c.SignatureAlgorithm != want || c.IsPQ != (want != "0") {
			t.Fatalf("OID suffix %d produced %+v", id, c)
		}
	}
}
