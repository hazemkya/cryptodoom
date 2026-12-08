package guides_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestGuideGoTLSUnpinnedDefaultsAndClassicalFallback(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	// Exact server config from /guides/go-tls-mlkem.md: MinVersion TLS 1.2, CurvePreferences nil.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
			}(c)
		}
	}()

	// 1. Default unpinned client must negotiate X25519MLKEM768 automatically.
	c1, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("default PQ dial failed: %v", err)
	}
	st1 := c1.ConnectionState()
	_ = c1.Close()
	if st1.Version != tls.VersionTLS13 || st1.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected TLS 1.3 X25519MLKEM768, got ver=0x%x curve=%v", st1.Version, st1.CurveID)
	}

	// 2. Classical TLS 1.3 fallback must still connect.
	c2, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("classical TLS 1.3 fallback failed: %v", err)
	}
	st2 := c2.ConnectionState()
	_ = c2.Close()
	if st2.CurveID != tls.X25519 {
		t.Fatalf("expected classical X25519 fallback, got %v", st2.CurveID)
	}

	// 3. Classical TLS 1.2 fallback must still connect.
	c3, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("classical TLS 1.2 fallback failed: %v", err)
	}
	st3 := c3.ConnectionState()
	_ = c3.Close()
	if st3.Version != tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2 fallback, got 0x%x", st3.Version)
	}
}

func TestGuideGoEnvelopeHPKEAndMLKEMImplicitRejection(t *testing.T) {
	// 1. Verify Go 1.26+ stdlib crypto/hpke hybrid KEMs from /guides/envelope-hybrid-kem.md.
	kems := []struct {
		name string
		kem  hpke.KEM
		kdf  hpke.KDF
	}{
		{"MLKEM768X25519", hpke.MLKEM768X25519(), hpke.HKDFSHA256()},
		{"MLKEM768P256", hpke.MLKEM768P256(), hpke.HKDFSHA256()},
		{"MLKEM1024P384", hpke.MLKEM1024P384(), hpke.HKDFSHA384()},
	}

	for _, tc := range kems {
		t.Run(tc.name, func(t *testing.T) {
			priv, err := tc.kem.GenerateKey()
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pubReloaded, err := tc.kem.NewPublicKey(priv.PublicKey().Bytes())
			if err != nil {
				t.Fatalf("NewPublicKey reload: %v", err)
			}

			info := []byte("cryptodoom-envelope-v2")
			plaintext := []byte("post-quantum secret payload")
			sealed, err := hpke.Seal(pubReloaded, tc.kdf, hpke.AES256GCM(), info, plaintext)
			if err != nil {
				t.Fatalf("hpke.Seal: %v", err)
			}
			opened, err := hpke.Open(priv, tc.kdf, hpke.AES256GCM(), info, sealed)
			if err != nil || !bytes.Equal(opened, plaintext) {
				t.Fatalf("hpke.Open mismatch: err=%v got=%q", err, opened)
			}

			// Negative tests: tampered ciphertext, truncated ciphertext, wrong info MUST fail.
			tampered := append([]byte(nil), sealed...)
			tampered[0] ^= 0x01
			if _, err := hpke.Open(priv, tc.kdf, hpke.AES256GCM(), info, tampered); err == nil {
				t.Fatal("expected tampered HPKE ciphertext to fail authentication")
			}
			if _, err := hpke.Open(priv, tc.kdf, hpke.AES256GCM(), info, sealed[:len(sealed)-1]); err == nil {
				t.Fatal("expected truncated HPKE ciphertext to fail")
			}
			if _, err := hpke.Open(priv, tc.kdf, hpke.AES256GCM(), []byte("wrong-info"), sealed); err == nil {
				t.Fatal("expected wrong domain info to fail authentication")
			}
		})
	}

	// 2. Verify FIPS 203 ML-KEM-768 exact sizes, mlkemtest deterministic KAT hook, and implicit rejection + AEAD.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey()
	if len(ek.Bytes()) != 1184 || len(dk.Bytes()) != 64 {
		t.Fatalf("unexpected ML-KEM-768 sizes: ek=%d seed=%d", len(ek.Bytes()), len(dk.Bytes()))
	}

	rand32 := bytes.Repeat([]byte{0x42}, 32)
	ssKAT, ctKAT, err := mlkemtest.Encapsulate768(ek, rand32)
	if err != nil || len(ssKAT) != 32 || len(ctKAT) != 1088 {
		t.Fatalf("mlkemtest.Encapsulate768 failed: err=%v ss=%d ct=%d", err, len(ssKAT), len(ctKAT))
	}
	ssDec, err := dk.Decapsulate(ctKAT)
	if err != nil || !bytes.Equal(ssKAT, ssDec) {
		t.Fatalf("Decapsulate KAT mismatch: err=%v", err)
	}

	// FIPS 203 implicit rejection: 1-bit flip on valid-length ciphertext returns err == nil with different secret!
	badCT := append([]byte(nil), ctKAT...)
	badCT[0] ^= 0x01
	ssBad, err := dk.Decapsulate(badCT)
	if err != nil {
		t.Fatalf("FIPS 203 implicit rejection should not return err on 1088-byte ciphertext, got %v", err)
	}
	if bytes.Equal(ssBad, ssKAT) {
		t.Fatal("tampered ciphertext unexpectedly produced the same shared secret")
	}

	// Binding to AES-256-GCM catches the tampered ciphertext cleanly.
	kGood, _ := hkdf.Key(sha256.New, ssKAT, nil, "cryptodoom-aead", 32)
	kBad, _ := hkdf.Key(sha256.New, ssBad, nil, "cryptodoom-aead", 32)
	blkGood, _ := aes.NewCipher(kGood)
	gcmGood, _ := cipher.NewGCM(blkGood)
	nonce := make([]byte, gcmGood.NonceSize())
	ct := gcmGood.Seal(nil, nonce, []byte("secret"), []byte("v1:mlkem768"))

	blkBad, _ := aes.NewCipher(kBad)
	gcmBad, _ := cipher.NewGCM(blkBad)
	if _, err := gcmBad.Open(nil, nonce, ct, []byte("v1:mlkem768")); err == nil {
		t.Fatal("AEAD failed to reject implicit-rejection key")
	}
}

func TestGuideGoMLDSASignaturesAndNegativeInputs(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	seed := priv.Bytes()
	if len(seed) != 32 {
		t.Fatalf("expected 32-byte ML-DSA seed, got %d", len(seed))
	}
	reloaded, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := reloaded.Public().(*mldsa.PublicKey)
	if len(pub.Bytes()) != 1952 {
		t.Fatalf("expected 1952-byte ML-DSA-65 public key, got %d", len(pub.Bytes()))
	}

	msg := []byte("cryptodoom release manifest")
	sig, err := reloaded.Sign(rand.Reader, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 3309 {
		t.Fatalf("expected 3309-byte ML-DSA-65 signature, got %d", len(sig))
	}
	if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
		t.Fatalf("valid ML-DSA-65 signature failed verification: %v", err)
	}

	// Mandatory 5-point negative verification gate from /guides/signatures-mldsa-slhdsa.md:
	flippedSig := append([]byte(nil), sig...)
	flippedSig[10] ^= 0x01
	flippedMsg := append([]byte(nil), msg...)
	flippedMsg[0] ^= 0x01
	negCases := []struct {
		name string
		m    []byte
		s    []byte
	}{
		{"empty signature", msg, nil},
		{"truncated signature", msg, sig[:len(sig)-1]},
		{"extended signature", msg, append(append([]byte(nil), sig...), 0x00)},
		{"1-bit flipped signature", msg, flippedSig},
		{"1-bit flipped message", flippedMsg, sig},
	}
	for _, tc := range negCases {
		if err := mldsa.Verify(pub, tc.m, tc.s, nil); err == nil {
			t.Errorf("negative test %q unexpectedly verified!", tc.name)
		}
	}
}

func TestGuideGoSSHDefaultPQAndClassicalFallback(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(hostSigner) // Leave KeyExchanges nil -> defaults put mlkem768x25519-sha256 first!

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, _, _, err := ssh.NewServerConn(conn, srvCfg)
				if err == nil {
					_ = sc.Close()
				}
			}(c)
		}
	}()

	// 1. Default client (nil KeyExchanges) must negotiate mlkem768x25519-sha256 automatically.
	c1, _, _, err := ssh.NewClientConn(mustDialTCP(t, ln.Addr().String()), ln.Addr().String(), &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("default PQ SSH dial failed: %v", err)
	}
	alg1 := c1.(ssh.AlgorithmsConnMetadata).Algorithms()
	_ = c1.Close()
	if alg1.KeyExchange != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("expected default SSH KEX %s, got %s", ssh.KeyExchangeMLKEM768X25519, alg1.KeyExchange)
	}

	// 2. Classical curve25519-sha256 client must still connect cleanly.
	c2, _, _, err := ssh.NewClientConn(mustDialTCP(t, ln.Addr().String()), ln.Addr().String(), &ssh.ClientConfig{
		User:            "test",
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("classical SSH fallback failed: %v", err)
	}
	alg2 := c2.(ssh.AlgorithmsConnMetadata).Algorithms()
	_ = c2.Close()
	if alg2.KeyExchange != ssh.KeyExchangeCurve25519 {
		t.Fatalf("expected classical SSH KEX %s, got %s", ssh.KeyExchangeCurve25519, alg2.KeyExchange)
	}
}

func mustDialTCP(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
