package probe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// Standard TLS wire constants used by diagnostic probes that Go's crypto/tls
// deliberately refuses to emit (TLS 1.0/1.1, static RSA, draft Kyber, raw HRR).
const (
	tlsVersion10 = 0x0301
	tlsVersion11 = 0x0302
	tlsVersion12 = 0x0303
	tlsVersion13 = 0x0304

	tlsRecordTypeAlert     = 21
	tlsRecordTypeHandshake = 22

	tlsHandshakeClientHello = 1
	tlsHandshakeServerHello = 2

	tlsExtServerName        = 0x0000
	tlsExtSupportedGroups   = 0x000a
	tlsExtECPointFormats    = 0x000b
	tlsExtSignatureAlgs     = 0x000d
	tlsExtSupportedVersions = 0x002b
	tlsExtKeyShare          = 0x0033

	groupX25519          uint16 = 0x001d
	groupSecP256r1       uint16 = 0x0017
	groupSecP384r1       uint16 = 0x0018
	groupX25519MLKEM768  uint16 = 0x11ec
	groupSecP256MLKEM768 uint16 = 0x11eb
	groupSecP384MLKEM10  uint16 = 0x11ed
	groupMLKEM1024       uint16 = 0x0202
	groupDraftKyber768   uint16 = 0x6399
)

// RFC 8446 Section 4.1.3 HelloRetryRequest SHA-256("HelloRetryRequest") random sentinel.
var hrrMagicRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

type wireProbeResult struct {
	Accepted          bool
	HelloRetryRequest bool
	ServerVersion     uint16
	CipherSuite       uint16
	SelectedGroup     uint16
	AlertCode         uint8
	GotAlert          bool
	NetworkDropped    bool // Timeout or unexpected EOF/RST without TLS alert (MTU/middlebox indicator)
	Err               error
}

type wireKeyShare struct {
	Group uint16
	Bytes []byte
}

type wireHelloSpec struct {
	ServerName        string
	LegacyVersion     uint16
	SupportedVersions []uint16
	CipherSuites      []uint16
	Groups            []uint16
	KeyShares         []wireKeyShare
}

// buildClientHelloRecord constructs a standards-compliant TLS ClientHello record
// using golang.org/x/crypto/cryptobyte (the same encoder Go's crypto/tls uses).
func buildClientHelloRecord(spec wireHelloSpec) ([]byte, error) {
	randomBytes := make([]byte, 32)
	if _, err := rand.Read(randomBytes); err != nil {
		return nil, err
	}
	sessionID := make([]byte, 32)
	if _, err := rand.Read(sessionID); err != nil {
		return nil, err
	}

	var hello cryptobyte.Builder
	hello.AddUint8(tlsHandshakeClientHello)
	hello.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(spec.LegacyVersion)
		b.AddBytes(randomBytes)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(sessionID)
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, cs := range spec.CipherSuites {
				b.AddUint16(cs)
			}
		})
		// Compression methods: null only (0x00)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(0)
		})
		// Extensions
		b.AddUint16LengthPrefixed(func(ext *cryptobyte.Builder) {
			// SNI (RFC 6066)
			if spec.ServerName != "" && net.ParseIP(spec.ServerName) == nil {
				ext.AddUint16(tlsExtServerName)
				ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
						list.AddUint8(0) // host_name
						list.AddUint16LengthPrefixed(func(name *cryptobyte.Builder) {
							name.AddBytes([]byte(spec.ServerName))
						})
					})
				})
			}

			// supported_groups
			if len(spec.Groups) > 0 {
				ext.AddUint16(tlsExtSupportedGroups)
				ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
						for _, g := range spec.Groups {
							list.AddUint16(g)
						}
					})
				})
			}

			// ec_point_formats (uncompressed) for legacy TLS 1.0-1.2 interop
			ext.AddUint16(tlsExtECPointFormats)
			ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(list *cryptobyte.Builder) {
					list.AddUint8(0)
				})
			})

			// signature_algorithms
			ext.AddUint16(tlsExtSignatureAlgs)
			ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
					for _, alg := range []uint16{
						0x0403, // ecdsa_secp256r1_sha256
						0x0503, // ecdsa_secp384r1_sha384
						0x0603, // ecdsa_secp521r1_sha512
						0x0807, // ed25519
						0x0804, // rsa_pss_rsae_sha256
						0x0805, // rsa_pss_rsae_sha384
						0x0806, // rsa_pss_rsae_sha512
						0x0401, // rsa_pkcs1_sha256
						0x0501, // rsa_pkcs1_sha384
						0x0601, // rsa_pkcs1_sha512
						0x0201, // rsa_pkcs1_sha1 (needed only so TLS 1.0/1.1 servers answer honestly)
					} {
						list.AddUint16(alg)
					}
				})
			})

			// supported_versions (TLS 1.3)
			if len(spec.SupportedVersions) > 0 {
				ext.AddUint16(tlsExtSupportedVersions)
				ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8LengthPrefixed(func(list *cryptobyte.Builder) {
						for _, v := range spec.SupportedVersions {
							list.AddUint16(v)
						}
					})
				})
			}

			// key_share (TLS 1.3)
			if len(spec.KeyShares) > 0 {
				ext.AddUint16(tlsExtKeyShare)
				ext.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(list *cryptobyte.Builder) {
						for _, ks := range spec.KeyShares {
							list.AddUint16(ks.Group)
							list.AddUint16LengthPrefixed(func(k *cryptobyte.Builder) {
								k.AddBytes(ks.Bytes)
							})
						}
					})
				})
			}
		})
	})

	msg, err := hello.Bytes()
	if err != nil {
		return nil, err
	}

	// Wrap handshake message in a single TLS Plaintext record (record version 0x0301 per RFC 8446 §5.1).
	var rec cryptobyte.Builder
	rec.AddUint8(tlsRecordTypeHandshake)
	rec.AddUint16(tlsVersion10)
	rec.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(msg)
	})
	return rec.Bytes()
}

// parseServerHelloResponse parses the first TLS record returned by a server.
func parseServerHelloResponse(recordType uint8, payload []byte) wireProbeResult {
	var res wireProbeResult
	if recordType == tlsRecordTypeAlert {
		res.GotAlert = true
		if len(payload) >= 2 {
			res.AlertCode = payload[1]
		}
		return res
	}
	if recordType != tlsRecordTypeHandshake || len(payload) < 4 {
		return res
	}

	s := cryptobyte.String(payload)
	var hsType uint8
	var body cryptobyte.String
	if !s.ReadUint8(&hsType) || !s.ReadUint24LengthPrefixed(&body) || hsType != tlsHandshakeServerHello {
		return res
	}

	var legacyVer uint16
	var serverRand []byte
	var sessID cryptobyte.String
	var cipherSuite uint16
	var comp uint8
	if !body.ReadUint16(&legacyVer) ||
		!body.ReadBytes(&serverRand, 32) ||
		!body.ReadUint8LengthPrefixed(&sessID) ||
		!body.ReadUint16(&cipherSuite) ||
		!body.ReadUint8(&comp) {
		return res
	}

	res.Accepted = true
	res.ServerVersion = legacyVer
	res.CipherSuite = cipherSuite
	if bytes.Equal(serverRand, hrrMagicRandom) {
		res.HelloRetryRequest = true
	}

	var exts cryptobyte.String
	if !body.Empty() && body.ReadUint16LengthPrefixed(&exts) {
		for !exts.Empty() {
			var extType uint16
			var extData cryptobyte.String
			if !exts.ReadUint16(&extType) || !exts.ReadUint16LengthPrefixed(&extData) {
				break
			}
			switch extType {
			case tlsExtSupportedVersions:
				var negotiatedVer uint16
				if extData.ReadUint16(&negotiatedVer) {
					res.ServerVersion = negotiatedVer
				}
			case tlsExtKeyShare:
				var group uint16
				if extData.ReadUint16(&group) {
					res.SelectedGroup = group
				}
			}
		}
	}
	return res
}

func runWireProbe(ctx context.Context, dialer *net.Dialer, addr string, spec wireHelloSpec, timeout time.Duration) wireProbeResult {
	rec, err := buildClientHelloRecord(spec)
	if err != nil {
		return wireProbeResult{Err: err}
	}

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		return wireProbeResult{Err: err}
	}
	defer conn.Close()
	setConnDeadline(conn, pctx, timeout)

	if _, err := conn.Write(rec); err != nil {
		return wireProbeResult{NetworkDropped: isDropError(ctx, err), Err: err}
	}

	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return wireProbeResult{NetworkDropped: isDropError(ctx, err), Err: err}
	}
	recType := hdr[0]
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384+256 {
		return wireProbeResult{Err: fmt.Errorf("invalid TLS record length %d", recLen)}
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return wireProbeResult{NetworkDropped: isDropError(ctx, err), Err: err}
	}
	return parseServerHelloResponse(recType, payload)
}

// isDropError returns true only for network-level drops (EOF, RST, or per-probe timeout)
// while the parent context is still live and no TLS alert was received.
func isDropError(parentCtx context.Context, err error) bool {
	if err == nil || parentCtx.Err() != nil {
		return false
	}
	var alertErr tls.AlertError
	if errors.As(err, &alertErr) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// generateX25519MLKEM768KeyShare creates a genuine 1,216-byte RFC 10024 key share
// (1,184 B ML-KEM-768 encapsulation key || 32 B X25519 public key) using Go stdlib.
func generateX25519MLKEM768KeyShare() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ecKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	ecBytes := ecKey.PublicKey().Bytes()
	out := make([]byte, 0, len(ekBytes)+len(ecBytes))
	out = append(out, ekBytes...)
	out = append(out, ecBytes...)
	return out, nil
}

// generateDraftKyberKeyShare creates a 1,216-byte key share for legacy draft 0x6399
// (32 B X25519 || 1,184 B Kyber768 — reversed order from final RFC 10024).
func generateDraftKyberKeyShare() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ecKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ecBytes := ecKey.PublicKey().Bytes()
	ekBytes := dk.EncapsulationKey().Bytes()
	out := make([]byte, 0, len(ecBytes)+len(ekBytes))
	out = append(out, ecBytes...)
	out = append(out, ekBytes...)
	return out, nil
}

func probeLegacyTLSVersion(ctx context.Context, dialer *net.Dialer, addr, sni string, version uint16, timeout time.Duration) checkResult {
	res := runWireProbe(ctx, dialer, addr, wireHelloSpec{
		ServerName:    sni,
		LegacyVersion: version,
		CipherSuites: []uint16{
			0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
			0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
			0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
			0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
			0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
			0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
		},
		Groups: []uint16{groupSecP256r1, groupSecP384r1, groupX25519},
	}, timeout)
	return checkResult{OK: res.Accepted && !res.HelloRetryRequest && res.ServerVersion == version, TimedOut: isTimeoutErr(res.Err)}
}

func probeStaticRSA(ctx context.Context, dialer *net.Dialer, addr, sni string, timeout time.Duration) checkResult {
	staticRSASuites := []uint16{
		0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
		0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
		0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
		0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
	}
	res := runWireProbe(ctx, dialer, addr, wireHelloSpec{
		ServerName:    sni,
		LegacyVersion: tlsVersion12,
		CipherSuites:  staticRSASuites,
	}, timeout)
	if !res.Accepted || res.HelloRetryRequest || res.ServerVersion == tlsVersion13 {
		return checkResult{TimedOut: isTimeoutErr(res.Err)}
	}
	for _, cs := range staticRSASuites {
		if res.CipherSuite == cs {
			return checkResult{OK: true}
		}
	}
	return checkResult{}
}

func probeDraftKyber(ctx context.Context, dialer *net.Dialer, addr, sni string, timeout time.Duration) checkResult {
	ks, err := generateDraftKyberKeyShare()
	if err != nil {
		return checkResult{}
	}
	res := runWireProbe(ctx, dialer, addr, wireHelloSpec{
		ServerName:        sni,
		LegacyVersion:     tlsVersion12,
		SupportedVersions: []uint16{tlsVersion13},
		CipherSuites:      []uint16{0x1301, 0x1302, 0x1303},
		Groups:            []uint16{groupDraftKyber768},
		KeyShares:         []wireKeyShare{{Group: groupDraftKyber768, Bytes: ks}},
	}, timeout)
	return checkResult{OK: res.Accepted && res.ServerVersion == tlsVersion13 && res.SelectedGroup == groupDraftKyber768, TimedOut: isTimeoutErr(res.Err)}
}

func probeMLKEMWireBehavior(ctx context.Context, dialer *net.Dialer, addr, sni string, timeout time.Duration) wireProbeResult {
	pqShare, err := generateX25519MLKEM768KeyShare()
	if err != nil {
		return wireProbeResult{Err: err}
	}
	ecKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return wireProbeResult{Err: err}
	}
	// Send both X25519MLKEM768 and X25519 key shares (matching Chrome, Firefox, and Go crypto/tls)
	// so classical TLS 1.3 servers negotiate X25519 in 1-RTT instead of triggering a false HRR.
	return runWireProbe(ctx, dialer, addr, wireHelloSpec{
		ServerName:        sni,
		LegacyVersion:     tlsVersion12,
		SupportedVersions: []uint16{tlsVersion13},
		CipherSuites:      []uint16{0x1301, 0x1302, 0x1303},
		Groups:            []uint16{groupX25519MLKEM768, groupX25519, groupSecP256r1},
		KeyShares: []wireKeyShare{
			{Group: groupX25519MLKEM768, Bytes: pqShare},
			{Group: groupX25519, Bytes: ecKey.PublicKey().Bytes()},
		},
	}, timeout)
}
