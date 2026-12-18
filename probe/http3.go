package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

func advertisesHTTP3(altSvc string, httpsRecordH3 bool) bool {
	if httpsRecordH3 {
		return true
	}
	low := strings.ToLower(altSvc)
	return strings.Contains(low, "h3=") || strings.Contains(low, "h3-29=")
}

// probeHTTP3 runs a real QUIC/HTTP/3 TLS 1.3 handshake via quic-go (inheriting Go 1.27
// crypto/tls ML-KEM defaults) plus a classical fallback check to catch UDP fragmentation drops.
func probeHTTP3(
	ctx context.Context,
	guard *netGuard,
	host string,
	port int,
	ip netip.Addr,
	advertised bool,
) *HTTP3Result {
	res := &HTTP3Result{Advertised: advertised}
	if !ip.IsValid() {
		res.Error = "no IP available for HTTP/3 probe"
		return res
	}

	udpNet := "udp4"
	bindAddr := "0.0.0.0:0"
	if ip.Is6() {
		udpNet = "udp6"
		bindAddr = "[::]:0"
	}

	// Enforce SSRF check on the exact resolved UDP target before binding/dialing.
	if err := guard.checkIP(ip, uint16(port), udpNet); err != nil {
		res.Error = err.Error()
		return res
	}

	targetAddr := &net.UDPAddr{IP: ip.AsSlice(), Port: port}

	// 1. PQ-enabled QUIC handshake (Go 1.27 default unpinned CurvePreferences).
	pqState, pqMs, pqErr := dialQUICOnce(ctx, udpNet, bindAddr, targetAddr, host, nil, 3500*time.Millisecond)
	// 2. Classical QUIC handshake (proves classical H3 fallback & detects UDP MTU fragmentation drops).
	clState, clMs, clErr := dialQUICOnce(ctx, udpNet, bindAddr, targetAddr, host, []tls.CurveID{tls.X25519, tls.CurveP256}, 3500*time.Millisecond)

	res.ClassicalFallbackOK = clErr == nil
	if clErr == nil {
		res.ClassicalFallback = tlsAlgorithms(clState)
	} else {
		res.ClassicalFallbackInconclusive = isTimeoutErr(clErr)
	}
	// A lone PQ timeout may be the prober's own slowness; confirm before calling it fragmentation.
	if pqErr != nil && clErr == nil && isTimeoutErr(pqErr) {
		pqState, pqMs, pqErr = dialQUICOnce(ctx, udpNet, bindAddr, targetAddr, host, nil, retryTimeout)
	}

	if pqErr == nil {
		res.CipherSuite = tls.CipherSuiteName(pqState.CipherSuite)
		res.Reachable = true
		res.NegotiatedGroup = curveName(pqState.CurveID)
		res.NegotiatedGroupID = curveHex(pqState.CurveID)
		res.IsPQHybrid = isPQHybridCurve(pqState.CurveID)
		res.ALPN = pqState.NegotiatedProtocol
		res.LatencyMs = pqMs
		return res
	}

	if clErr == nil {
		res.CipherSuite = tls.CipherSuiteName(clState.CipherSuite)
		// A TLS alert or an expired overall budget does not imply packet loss.
		res.Reachable = true
		res.UDPFragmentationSuspected = ctx.Err() == nil && isTimeoutErr(pqErr)
		res.NegotiatedGroup = curveName(clState.CurveID)
		res.NegotiatedGroupID = curveHex(clState.CurveID)
		res.ALPN = clState.NegotiatedProtocol
		res.LatencyMs = clMs
		res.Error = sanitizeProbeErr(pqErr)
		return res
	}

	res.Error = sanitizeProbeErr(pqErr)
	return res
}

func dialQUICOnce(
	ctx context.Context,
	udpNet, bindAddr string,
	target *net.UDPAddr,
	sni string,
	curves []tls.CurveID,
	timeout time.Duration,
) (tls.ConnectionState, int64, error) {
	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pconn, err := net.ListenPacket(udpNet, bindAddr)
	if err != nil {
		return tls.ConnectionState{}, time.Since(start).Milliseconds(), err
	}
	defer pconn.Close()

	tlsConf := &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}
	qConf := &quic.Config{
		HandshakeIdleTimeout: timeout,
		MaxIdleTimeout:       timeout,
	}

	conn, err := quic.Dial(pctx, pconn, target, tlsConf, qConf)
	if err != nil {
		return tls.ConnectionState{}, time.Since(start).Milliseconds(), err
	}
	state := conn.ConnectionState().TLS
	_ = conn.CloseWithError(0, "probe complete")
	return state, time.Since(start).Milliseconds(), nil
}
