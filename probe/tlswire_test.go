package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

func TestBuildClientHelloRecordMLKEM(t *testing.T) {
	ks, err := generateX25519MLKEM768KeyShare()
	if err != nil {
		t.Fatalf("generateX25519MLKEM768KeyShare: %v", err)
	}
	if len(ks) != 1216 {
		t.Fatalf("expected 1216-byte RFC 10024 key share, got %d", len(ks))
	}

	rec, err := buildClientHelloRecord(wireHelloSpec{
		ServerName:        "cryptodoom.hazem.sa",
		LegacyVersion:     tlsVersion12,
		SupportedVersions: []uint16{tlsVersion13},
		CipherSuites:      []uint16{0x1301, 0x1302, 0x1303},
		Groups:            []uint16{groupX25519MLKEM768, groupX25519},
		KeyShares:         []wireKeyShare{{Group: groupX25519MLKEM768, Bytes: ks}},
	})
	if err != nil {
		t.Fatalf("buildClientHelloRecord: %v", err)
	}
	if rec[0] != tlsRecordTypeHandshake {
		t.Fatalf("expected handshake record type 22, got %d", rec[0])
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if recLen != len(rec)-5 {
		t.Fatalf("record length header %d != actual payload %d", recLen, len(rec)-5)
	}
	if len(rec) < 1300 {
		t.Fatalf("expected multi-packet (~1.4-1.5 KB) PQ ClientHello, got %d bytes", len(rec))
	}
}

func TestParseServerHelloResponses(t *testing.T) {
	// 1. Alert record
	alertRes := parseServerHelloResponse(tlsRecordTypeAlert, []byte{2, 40})
	if !alertRes.GotAlert || alertRes.AlertCode != 40 || alertRes.Accepted {
		t.Fatalf("unexpected alert parse result: %+v", alertRes)
	}

	// 2. Normal TLS 1.3 ServerHello selecting X25519MLKEM768 (0x11EC)
	normalPayload := buildSyntheticServerHello(t, make([]byte, 32), 0x1301, tlsVersion13, groupX25519MLKEM768, true)
	normRes := parseServerHelloResponse(tlsRecordTypeHandshake, normalPayload)
	if !normRes.Accepted || normRes.HelloRetryRequest || normRes.ServerVersion != tlsVersion13 || normRes.SelectedGroup != groupX25519MLKEM768 {
		t.Fatalf("unexpected normal ServerHello parse: %+v", normRes)
	}

	// 3. TLS 1.3 HelloRetryRequest (magic random) requesting X25519 (0x001D)
	hrrPayload := buildSyntheticServerHello(t, hrrMagicRandom, 0x1301, tlsVersion13, groupX25519, false)
	hrrRes := parseServerHelloResponse(tlsRecordTypeHandshake, hrrPayload)
	if !hrrRes.Accepted || !hrrRes.HelloRetryRequest || hrrRes.SelectedGroup != groupX25519 {
		t.Fatalf("unexpected HRR parse: %+v", hrrRes)
	}
}

func TestIsDropError(t *testing.T) {
	liveCtx := context.Background()
	if !isDropError(liveCtx, io.EOF) {
		t.Fatal("expected io.EOF with live parent ctx to be classified as drop")
	}
	if isDropError(liveCtx, tls.AlertError(40)) {
		t.Fatal("TLS alert must never be classified as middlebox network drop")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if isDropError(canceledCtx, io.EOF) {
		t.Fatal("parent context cancellation must never be classified as middlebox drop")
	}
}

func TestWireCheckDistinguishesSilenceFromRefusal(t *testing.T) {
	serve := func(t *testing.T, handle func(net.Conn)) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handle(c)
			}
		}()
		return ln.Addr().String()
	}
	dialer := &net.Dialer{}

	silent := serve(t, func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // read the ClientHello, never answer
	})
	if got := probeLegacyTLSVersion(context.Background(), dialer, silent, "x.test", tlsVersion10, 200*time.Millisecond); got.OK || !got.TimedOut {
		t.Fatalf("silent server: got %+v, want TimedOut", got)
	}

	refusing := serve(t, func(c net.Conn) { c.Close() })
	if got := probeLegacyTLSVersion(context.Background(), dialer, refusing, "x.test", tlsVersion10, 200*time.Millisecond); got.OK || got.TimedOut {
		t.Fatalf("refusing server: got %+v, want a definite no", got)
	}
}

func buildSyntheticServerHello(t *testing.T, random []byte, cs uint16, ver uint16, group uint16, includeKeyShareBody bool) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddUint8(tlsHandshakeServerHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tlsVersion12)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {})
		b.AddUint16(cs)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(ext *cryptobyte.Builder) {
			ext.AddUint16(tlsExtSupportedVersions)
			ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(ver)
			})
			ext.AddUint16(tlsExtKeyShare)
			ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(group)
				if includeKeyShareBody {
					b.AddUint16LengthPrefixed(func(k *cryptobyte.Builder) {
						k.AddBytes([]byte{1, 2, 3, 4})
					})
				}
			})
		})
	})
	out, err := b.Bytes()
	if err != nil {
		t.Fatalf("buildSyntheticServerHello: %v", err)
	}
	return out
}
