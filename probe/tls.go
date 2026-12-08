package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FIPS 205 SLH-DSA OID arc: 2.16.840.1.101.3.4.3.20 .. 2.16.840.1.101.3.4.3.31
var oidArcSLHDSA = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}

// RFC 4055 RSASSA-PSS OID & SHA-1 OID for detecting SHA-1 inside RSA-PSS parameters.
var (
	oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
)

type rawCertTBSSig struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
}

type rsaPSSParams struct {
	HashAlgorithm pkix.AlgorithmIdentifier `asn1:"explicit,tag:0,optional"`
}

func curveName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case 0:
		return ""
	default:
		return id.String()
	}
}

func curveHex(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	return fmt.Sprintf("0x%04X", uint16(id))
}

func isPQHybridCurve(id tls.CurveID) bool {
	return id == tls.X25519MLKEM768 || id == tls.SecP256r1MLKEM768 || id == tls.SecP384r1MLKEM1024
}

func isAnyPQCurve(id tls.CurveID) bool {
	return isPQHybridCurve(id) || id == tls.MLKEM1024
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}

func dialTLSHandshake(
	ctx context.Context,
	dialer *net.Dialer,
	addr string,
	sni string,
	curves []tls.CurveID,
	minVer uint16,
	maxVer uint16,
	timeout time.Duration,
) (tls.ConnectionState, int64, error) {
	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, time.Since(start).Milliseconds(), err
	}
	defer rawConn.Close()

	cfg := &tls.Config{
		ServerName:         sni,
		MinVersion:         minVer,
		MaxVersion:         maxVer,
		CurvePreferences:   curves,
		InsecureSkipVerify: true, // Always verify explicitly via x509.Verify so we inspect untrusted/expired chains too.
		NextProtos:         []string{"h2", "http/1.1"},
	}

	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		return tls.ConnectionState{}, time.Since(start).Milliseconds(), err
	}
	return tlsConn.ConnectionState(), time.Since(start).Milliseconds(), nil
}

func probeTLSAndCerts(
	ctx context.Context,
	guard *netGuard,
	host string,
	port int,
	ips []netip.Addr,
	now time.Time,
) (TLSResult, CertificateResult) {
	tlsRes := TLSResult{
		OfferedPQGroup: "X25519MLKEM768 (0x11EC)",
		PQCLevel:       "classical_only",
	}
	certRes := CertificateResult{}

	if len(ips) == 0 {
		tlsRes.Error = "no reachable public IP addresses resolved"
		return tlsRes, certRes
	}

	// Cap multi-IP probing at 4 balanced IPv4/IPv6 addresses.
	probeIPs := ips
	if len(probeIPs) > 4 {
		probeIPs = probeIPs[:4]
	}

	dialer := guard.dialer(4 * time.Second)

	// Select the first reachable IP from probeIPs (trying IPv4/IPv6 failover cleanly).
	primaryIdx := 0
	var primaryState, classical13State tls.ConnectionState
	var primaryMs, classical13Ms int64
	var primaryErr, classical13Err error
	for idx, ip := range probeIPs {
		addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		pState, pMs, pErr := dialTLSHandshake(ctx, dialer, addr, host, nil, tls.VersionTLS12, tls.VersionTLS13, 4*time.Second)
		cState, cMs, cErr := dialTLSHandshake(
			ctx, dialer, addr, host,
			[]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			tls.VersionTLS13, tls.VersionTLS13, 4*time.Second,
		)
		primaryIdx = idx
		primaryState, primaryMs, primaryErr = pState, pMs, pErr
		classical13State, classical13Ms, classical13Err = cState, cMs, cErr
		if pErr == nil || cErr == nil {
			break
		}
	}
	primaryAddr := net.JoinHostPort(probeIPs[primaryIdx].String(), strconv.Itoa(port))

	// A timeout on its own says nothing about the server: the prober may have been
	// starved of CPU. Retry once before reading it as a middlebox drop or a broken
	// classical fallback.
	if primaryErr != nil && classical13Err == nil && isTimeoutErr(primaryErr) {
		primaryState, primaryMs, primaryErr = dialTLSHandshake(ctx, dialer, primaryAddr, host, nil, tls.VersionTLS12, tls.VersionTLS13, retryTimeout)
	}
	if primaryErr == nil && classical13Err != nil && isTimeoutErr(classical13Err) {
		classical13State, classical13Ms, classical13Err = dialTLSHandshake(
			ctx, dialer, primaryAddr, host,
			[]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			tls.VersionTLS13, tls.VersionTLS13, retryTimeout,
		)
	}
	var inconclusive []string
	if primaryErr == nil && classical13Err != nil && isTimeoutErr(classical13Err) {
		inconclusive = append(inconclusive, CheckClassicalTLS13Fallback)
	}

	if primaryErr != nil && classical13Err == nil {
		// Only classify as middlebox MTU drop when primary failed with a genuine network drop (not a TLS alert or parent timeout).
		if isDropError(ctx, primaryErr) {
			tlsRes.MiddleboxMTUDrop = true
		} else if isTimeoutErr(primaryErr) {
			inconclusive = append(inconclusive, CheckPQClientHelloDrop)
		}
		primaryState = classical13State
		primaryMs = classical13Ms
		primaryErr = nil
	} else if primaryErr != nil {
		// Try TLS 1.2 classical fallback as last resort so TLS 1.2-only hosts still get an honest report.
		t12State, t12Ms, t12Err := dialTLSHandshake(
			ctx, dialer, primaryAddr, host,
			[]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			tls.VersionTLS12, tls.VersionTLS12, 4*time.Second,
		)
		if t12Err != nil {
			tlsRes.Error = sanitizeProbeErr(primaryErr)
			return tlsRes, certRes
		}
		primaryState = t12State
		primaryMs = t12Ms
		primaryErr = nil
	}

	tlsRes.Reachable = true
	tlsRes.Protocol = tlsVersionString(primaryState.Version)
	tlsRes.CipherSuite = tls.CipherSuiteName(primaryState.CipherSuite)
	tlsRes.NegotiatedGroup = curveName(primaryState.CurveID)
	tlsRes.NegotiatedGroupID = curveHex(primaryState.CurveID)
	tlsRes.IsPQHybrid = isPQHybridCurve(primaryState.CurveID)
	tlsRes.IsBrowserDefaultPQ = primaryState.CurveID == tls.X25519MLKEM768
	tlsRes.HandshakeMs = primaryMs
	tlsRes.ClassicalTLS13FallbackOK = classical13Err == nil && classical13State.Version == tls.VersionTLS13

	// Audit the certificate chain from the primary handshake immediately.
	certRes = auditCertificateChain(primaryState.PeerCertificates, host, now)

	// Run targeted PQ group probes, TLS 1.2 fallback, wire diagnostics, secondary IPs, and HTTP header edge check concurrently.
	pqTargets := []struct {
		curve    tls.CurveID
		name     string
		hex      string
		standard string
	}{
		{tls.X25519MLKEM768, "X25519MLKEM768", "0x11EC", "RFC 10024 (browser default)"},
		{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", "0x11EB", "RFC 10024 (FIPS hybrid)"},
		{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", "0x11ED", "RFC 10024 (CNSA 2.0 hybrid)"},
		{tls.MLKEM1024, "MLKEM1024", "0x0202", "FIPS 203 pure ML-KEM-1024"},
	}

	groupResults := make([]GroupProbe, len(pqTargets))
	ipResults := make([]IPProbeResult, len(probeIPs))
	ipResults[primaryIdx] = IPProbeResult{
		IP:              probeIPs[primaryIdx].String(),
		Family:          ipFamily(probeIPs[primaryIdx]),
		Reachable:       true,
		Protocol:        tlsRes.Protocol,
		NegotiatedGroup: tlsRes.NegotiatedGroup,
		IsPQHybrid:      tlsRes.IsPQHybrid,
		LatencyMs:       primaryMs,
	}

	var wg sync.WaitGroup

	// Targeted PQ group probes (so FIPS/CNSA servers preferring SecP hybrids are never missed).
	groupTimedOut := make([]bool, len(pqTargets))
	probeGroup := func(idx int, timeout time.Duration) {
		t := pqTargets[idx]
		st, ms, err := dialTLSHandshake(
			ctx, dialer, primaryAddr, host,
			[]tls.CurveID{t.curve}, tls.VersionTLS13, tls.VersionTLS13, timeout,
		)
		gp := GroupProbe{
			Name:      t.name,
			CodePoint: t.hex,
			Standard:  t.standard,
			LatencyMs: ms,
		}
		if err == nil && st.Version == tls.VersionTLS13 && st.CurveID == t.curve {
			gp.Supported = true
		} else if err != nil {
			gp.Error = err.Error()
		}
		groupResults[idx] = gp
		groupTimedOut[idx] = isTimeoutErr(err)
	}
	for i, target := range pqTargets {
		if target.curve == primaryState.CurveID && primaryState.Version == tls.VersionTLS13 {
			groupResults[i] = GroupProbe{
				Name:      target.name,
				CodePoint: target.hex,
				Supported: true,
				Standard:  target.standard,
				LatencyMs: primaryMs,
			}
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			probeGroup(idx, 3500*time.Millisecond)
		}(i)
	}

	// Classical TLS 1.2 probe.
	var tls12 checkResult
	probeTLS12 := func(timeout time.Duration) {
		st, _, err := dialTLSHandshake(
			ctx, dialer, primaryAddr, host,
			[]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			tls.VersionTLS12, tls.VersionTLS12, timeout,
		)
		tls12 = checkResult{OK: err == nil && st.Version == tls.VersionTLS12, TimedOut: isTimeoutErr(err)}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		probeTLS12(3 * time.Second)
	}()

	// Wire-level diagnostic probes (TLS 1.0, TLS 1.1, static RSA, draft Kyber 0x6399, HRR/MTU).
	var tls10, tls11, staticRSA, draftKyber checkResult
	var mlkemWire wireProbeResult
	wireChecks := []struct {
		id  string
		out *checkResult
		run func(time.Duration) checkResult
	}{
		{CheckTLS10, &tls10, func(t time.Duration) checkResult {
			return probeLegacyTLSVersion(ctx, dialer, primaryAddr, host, tlsVersion10, t)
		}},
		{CheckTLS11, &tls11, func(t time.Duration) checkResult {
			return probeLegacyTLSVersion(ctx, dialer, primaryAddr, host, tlsVersion11, t)
		}},
		{CheckStaticRSA, &staticRSA, func(t time.Duration) checkResult {
			return probeStaticRSA(ctx, dialer, primaryAddr, host, t)
		}},
		{CheckDraftKyber, &draftKyber, func(t time.Duration) checkResult {
			return probeDraftKyber(ctx, dialer, primaryAddr, host, t)
		}},
	}
	for _, c := range wireChecks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			*c.out = c.run(3 * time.Second)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		mlkemWire = probeMLKEMWireBehavior(ctx, dialer, primaryAddr, host, 3*time.Second)
	}()

	// Multi-IP consistency across remaining A/AAAA records.
	for i := 0; i < len(probeIPs); i++ {
		if i == primaryIdx {
			continue
		}
		wg.Add(1)
		go func(idx int, ip netip.Addr) {
			defer wg.Done()
			addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
			st, ms, err := dialTLSHandshake(ctx, dialer, addr, host, nil, tls.VersionTLS12, tls.VersionTLS13, 3500*time.Millisecond)
			r := IPProbeResult{
				IP:        ip.String(),
				Family:    ipFamily(ip),
				LatencyMs: ms,
			}
			if err != nil {
				r.Error = sanitizeProbeErr(err)
			} else {
				r.Reachable = true
				r.Protocol = tlsVersionString(st.Version)
				r.NegotiatedGroup = curveName(st.CurveID)
				r.IsPQHybrid = isPQHybridCurve(st.CurveID)
			}
			ipResults[idx] = r
		}(i, probeIPs[i])
	}

	// Lightweight HTTPS HEAD for Alt-Svc (HTTP/3 discovery) and CDN edge attribution.
	var altSvc, edgeProvider string
	wg.Add(1)
	go func() {
		defer wg.Done()
		altSvc, edgeProvider = fetchHTTPSMetadata(ctx, guard, host, port)
	}()

	wg.Wait()

	// Retry, once and concurrently, every check whose first attempt timed out.
	var retries []func()
	for i := range pqTargets {
		if groupTimedOut[i] {
			retries = append(retries, func() { probeGroup(i, retryTimeout) })
		}
	}
	if tls12.TimedOut {
		retries = append(retries, func() { probeTLS12(retryTimeout) })
	}
	for _, c := range wireChecks {
		if c.out.TimedOut {
			retries = append(retries, func() { *c.out = c.run(retryTimeout) })
		}
	}
	if isTimeoutErr(mlkemWire.Err) {
		retries = append(retries, func() {
			mlkemWire = probeMLKEMWireBehavior(ctx, dialer, primaryAddr, host, retryTimeout)
		})
	}
	runConcurrently(retries)

	for i := range groupResults {
		if groupTimedOut[i] {
			groupResults[i].Inconclusive = true
			inconclusive = append(inconclusive, CheckPQGroupPrefix+groupResults[i].Name)
		}
	}
	if tls12.TimedOut {
		inconclusive = append(inconclusive, CheckClassicalTLS12)
	}
	for _, c := range wireChecks {
		if c.out.TimedOut {
			inconclusive = append(inconclusive, c.id)
		}
	}

	tlsRes.SupportedPQGroups = groupResults
	tlsRes.ClassicalTLS12OK = tls12.OK
	tlsRes.TLS10Accepted = tls10.OK
	tlsRes.TLS11Accepted = tls11.OK
	tlsRes.StaticRSAAccepted = staticRSA.OK
	tlsRes.DraftKyberAccepted = draftKyber.OK
	tlsRes.HelloRetryRequest = mlkemWire.HelloRetryRequest
	// Two timeouts in a row of the ~1.5 KB PQ ClientHello while the compact classical
	// one succeeds is the drop signal. Only the overall deadline expiring is inconclusive.
	if mlkemWire.NetworkDropped && !mlkemWire.GotAlert && tlsRes.ClassicalTLS13FallbackOK && !tlsRes.IsPQHybrid {
		tlsRes.MiddleboxMTUDrop = true
	} else if isTimeoutErr(mlkemWire.Err) && ctx.Err() != nil && !slices.Contains(inconclusive, CheckPQClientHelloDrop) {
		inconclusive = append(inconclusive, CheckPQClientHelloDrop)
	}
	tlsRes.InconclusiveChecks = inconclusive
	tlsRes.AltSvc = altSvc
	tlsRes.IPResults = ipResults

	// Detect split PQ rollout across multiple IPs (e.g. IPv4 PQ enabled while IPv6 is classical-only).
	if len(ipResults) > 1 {
		sawPQ, sawClassical := false, false
		for _, ir := range ipResults {
			if !ir.Reachable {
				continue
			}
			if ir.IsPQHybrid {
				sawPQ = true
			} else {
				sawClassical = true
			}
		}
		if sawPQ && sawClassical {
			tlsRes.SplitRolloutDetected = true
		}
	}

	// If default unpinned Go 1.27 ClientHello (which already offers X25519MLKEM768,
	// SecP256r1MLKEM768, and SecP384r1MLKEM1024) negotiated a classical curve while a
	// forced PQ hybrid probe succeeded, do NOT falsely award PQ credit: browsers will
	// also get classical TLS until server group preference puts PQ ahead of classical.
	// Only promote pure MLKEM1024 (which Go 1.27 does not offer in unpinned defaults)
	// when TLS 1.3 was negotiated.
	if !isAnyPQCurve(primaryState.CurveID) && primaryState.Version == tls.VersionTLS13 {
		if hasSupportedGroup(groupResults, "X25519MLKEM768") ||
			hasSupportedGroup(groupResults, "SecP256r1MLKEM768") ||
			hasSupportedGroup(groupResults, "SecP384r1MLKEM1024") {
			tlsRes.ServerPrefersClassicalOverPQ = true
		} else if hasSupportedGroup(groupResults, "MLKEM1024") {
			tlsRes.NegotiatedGroup = "MLKEM1024"
			tlsRes.NegotiatedGroupID = "0x0202"
		}
	}

	switch {
	case tlsRes.IsBrowserDefaultPQ:
		tlsRes.PQCLevel = "hybrid_mlkem768"
	case tlsRes.IsPQHybrid:
		tlsRes.PQCLevel = "hybrid_secp_mlkem"
	case primaryState.Version == tls.VersionTLS13 && !tlsRes.ServerPrefersClassicalOverPQ && hasSupportedGroup(groupResults, "MLKEM1024"):
		tlsRes.PQCLevel = "pure_mlkem"
	case tlsRes.DraftKyberAccepted:
		tlsRes.PQCLevel = "draft_kyber"
	default:
		tlsRes.PQCLevel = "classical_only"
	}

	if edgeProvider != "" {
		tlsRes.CDNEdgeOnly = true
		tlsRes.EdgeProvider = edgeProvider
		tlsRes.EdgeCaveat = fmt.Sprintf(
			"Detected %s edge termination. Public port %d reflects the CDN edge only; verify CDN-to-origin TLS and internal services separately (for example with the local cryptodoom CLI).",
			edgeProvider, port,
		)
	}

	return tlsRes, certRes
}

// retryTimeout is the budget for the single retry of a check whose first attempt timed out.
const retryTimeout = 5 * time.Second

// checkResult is the outcome of a yes/no diagnostic. TimedOut means the probe got
// no answer, so OK carries no information about the server.
type checkResult struct {
	OK       bool
	TimedOut bool
}

func runConcurrently(fns []func()) {
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}
	wg.Wait()
}

func hasSupportedGroup(groups []GroupProbe, name string) bool {
	for _, g := range groups {
		if g.Name == name && g.Supported {
			return true
		}
	}
	return false
}

func ipFamily(ip netip.Addr) string {
	if ip.Is6() {
		return "ipv6"
	}
	return "ipv4"
}

func fetchHTTPSMetadata(ctx context.Context, guard *netGuard, host string, port int) (altSvc, edgeProvider string) {
	client := guard.safeHTTPClient(3 * time.Second)
	// Do NOT follow redirects here so Alt-Svc and CDN headers reflect host itself, not a redirect target.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	target := fmt.Sprintf("https://%s/", formatURLHost(host, port))
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return "", ""
	}
	req.Header.Set("User-Agent", "cryptodoom-probe/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 1024)

	altSvc = resp.Header.Get("Alt-Svc")
	edgeProvider = detectEdgeProvider(resp.Header)
	return altSvc, edgeProvider
}

func detectEdgeProvider(h http.Header) string {
	server := strings.ToLower(h.Get("Server"))
	via := strings.ToLower(h.Get("Via"))
	switch {
	case h.Get("Cf-Ray") != "" || strings.Contains(server, "cloudflare"):
		return "Cloudflare"
	case h.Get("X-Vercel-Id") != "" || strings.Contains(server, "vercel"):
		return "Vercel"
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(via, "cloudfront"):
		return "Amazon CloudFront"
	case h.Get("X-Served-By") != "" && h.Get("Fastly-Debug-Digest") != "" || strings.Contains(via, "varnish") && h.Get("X-Fastly-Request-Id") != "":
		return "Fastly"
	case h.Get("X-Fastly-Request-Id") != "":
		return "Fastly"
	case strings.Contains(server, "akamaighost") || h.Get("X-Akamai-Transformed") != "":
		return "Akamai"
	case strings.Contains(server, "gws") || strings.Contains(server, "esf") || strings.Contains(server, "google frontend"):
		return "Google Front End"
	case h.Get("X-Azure-Ref") != "":
		return "Azure Front Door"
	case strings.Contains(server, "netlify") || h.Get("X-Nf-Request-Id") != "":
		return "Netlify"
	default:
		return ""
	}
}

// p256CACutoff is when Chrome (v164+) plans to stop trusting any chain with an ECDSA P-256
// CA key, with no grandfathering; Edge plans the same "by" that date (Chrome Root Program on
// the CCADB public list and the Microsoft Edge blog, both 4 December 2026). Chrome says the
// date could move earlier.
var p256CACutoff = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// Values of CertificateResult.P256Cutoff.
const (
	P256CutoffNone    = "none"
	P256CutoffRenewal = "renewal"
	P256CutoffBreaks  = "breaks"
)

func auditCertificateChain(peerCerts []*x509.Certificate, host string, now time.Time) CertificateResult {
	res := CertificateResult{}
	if len(peerCerts) == 0 {
		res.VerifyError = "server presented no certificates"
		return res
	}

	leaf := peerCerts[0]
	intermediates := x509.NewCertPool()
	for _, c := range peerCerts[1:] {
		intermediates.AddCert(c)
	}

	verifyOpts := x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
		CurrentTime:   now,
	}
	chains, verifyErr := leaf.Verify(verifyOpts)
	if verifyErr == nil && len(chains) > 0 {
		res.Verified = true
	} else if verifyErr != nil {
		res.VerifyError = verifyErr.Error()
	}

	// Select the best chain to display: prefer a verified chain that avoids ECDSA P-256 CAs if cross-signed.
	activeChain := peerCerts
	if len(chains) > 0 {
		activeChain = chains[0]
		for _, candidate := range chains {
			if !chainHasP256CA(candidate) {
				activeChain = candidate
				break
			}
		}
	}

	var p256CAs []string
	var weakSigs []string
	leafValidAtCutoff := true
	allStrongInterim := true
	allNonRootPQ := len(activeChain) > 0
	nonRootCount := 0

	for i, c := range activeChain {
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		} else if i == len(activeChain)-1 && c.IsCA && bytesEqualDN(c.RawSubject, c.RawIssuer) {
			role = "root"
		}

		summary := summarizeCert(c, role)
		res.Chain = append(res.Chain, summary)
		if i == 0 {
			cp := summary
			res.Leaf = &cp
			res.LeafLifetimeDays = summary.LifetimeDays
			res.DaysUntilExpiry = int(c.NotAfter.Sub(now).Hours() / 24)
			leafValidAtCutoff = !c.NotAfter.Before(p256CACutoff)
			res.MeetsCurrentSC081 = summary.LifetimeDays <= 200
			res.MeetsMar2027SC081 = summary.LifetimeDays <= 100
		}

		if role != "root" {
			nonRootCount++
			if !summary.IsPQ {
				allNonRootPQ = false
			}
		}

		if i > 0 && summary.IsP256CA {
			res.HasP256CA = true
			p256CAs = append(p256CAs, summary.Subject)
		}

		// Weak signature check: skip self-signed root hash algorithm, but still enforce RSA >= 2048 key size on all certs.
		if role != "root" {
			if weak := detectWeakCertSignature(c); weak != "" {
				weakSigs = append(weakSigs, fmt.Sprintf("%s (%s)", weak, summary.Subject))
			}
		} else if rsaKey, ok := c.PublicKey.(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
			weakSigs = append(weakSigs, fmt.Sprintf("RSA-%d (%s)", rsaKey.N.BitLen(), summary.Subject))
		}

		if !isInterimStrongKey(c) {
			allStrongInterim = false
		}
	}

	res.HasPQSignature = nonRootCount > 0 && allNonRootPQ
	res.P256CASubjects = p256CAs
	res.ChromeP256CutoffRisk = res.HasP256CA
	switch {
	case !res.HasP256CA:
		res.P256Cutoff = P256CutoffNone
	case leafValidAtCutoff:
		res.P256Cutoff = P256CutoffBreaks
	default:
		res.P256Cutoff = P256CutoffRenewal
	}
	res.WeakSignatureAlgorithms = weakSigs
	res.InterimStrengthOK = res.Verified && !res.HasP256CA && len(weakSigs) == 0 && allStrongInterim

	return res
}

func chainHasP256CA(chain []*x509.Certificate) bool {
	for i := 1; i < len(chain); i++ {
		if isECDSAP256Key(chain[i].PublicKey) {
			return true
		}
	}
	return false
}

func bytesEqualDN(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isECDSAP256Key(pub any) bool {
	ec, ok := pub.(*ecdsa.PublicKey)
	return ok && ec.Curve == elliptic.P256()
}

func isInterimStrongKey(c *x509.Certificate) bool {
	if isPQCert(c) {
		return true
	}
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P384() || k.Curve == elliptic.P521()
	case *rsa.PublicKey:
		return k.N.BitLen() >= 3072
	case ed25519.PublicKey:
		return false // 128-bit classical curve, not CNSA/P-384 interim tier
	default:
		return false
	}
}

func isPQCert(c *x509.Certificate) bool {
	switch c.SignatureAlgorithm {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return true
	}
	if _, ok := c.PublicKey.(*mldsa.PublicKey); ok {
		return true
	}
	return hasSLHDSAOID(c.Raw)
}

func hasSLHDSAOID(raw []byte) bool {
	var parsed rawCertTBSSig
	if _, err := asn1.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	oid := parsed.SignatureAlgorithm.Algorithm
	if len(oid) == len(oidArcSLHDSA)+1 {
		match := true
		for i := range oidArcSLHDSA {
			if oid[i] != oidArcSLHDSA[i] {
				match = false
				break
			}
		}
		if match && oid[len(oid)-1] >= 20 && oid[len(oid)-1] <= 31 {
			return true
		}
	}
	return false
}

func detectWeakCertSignature(c *x509.Certificate) string {
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA:
		return c.SignatureAlgorithm.String()
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return c.SignatureAlgorithm.String()
	}
	// Check for SHA-1 hidden inside RSASSA-PSS parameters (RFC 4055 defaults to SHA-1 if omitted!).
	var parsed rawCertTBSSig
	if _, err := asn1.Unmarshal(c.Raw, &parsed); err == nil {
		if parsed.SignatureAlgorithm.Algorithm.Equal(oidRSAPSS) {
			var p rsaPSSParams
			if len(parsed.SignatureAlgorithm.Parameters.FullBytes) == 0 {
				return "RSA-PSS-SHA1"
			}
			if _, err := asn1.Unmarshal(parsed.SignatureAlgorithm.Parameters.FullBytes, &p); err == nil {
				if len(p.HashAlgorithm.Algorithm) == 0 || p.HashAlgorithm.Algorithm.Equal(oidSHA1) {
					return "RSA-PSS-SHA1"
				}
			}
		}
	}
	if rsaKey, ok := c.PublicKey.(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
		return fmt.Sprintf("RSA-%d", rsaKey.N.BitLen())
	}
	return ""
}

func summarizeCert(c *x509.Certificate, role string) CertSummary {
	pubAlgo, keyDesc := describePublicKey(c.PublicKey)
	subj := c.Subject.CommonName
	if subj == "" {
		subj = c.Subject.String()
	}
	iss := c.Issuer.CommonName
	if iss == "" {
		iss = c.Issuer.String()
	}
	lifetimeDays := int(c.NotAfter.Sub(c.NotBefore).Hours() / 24)
	if lifetimeDays < 0 {
		lifetimeDays = 0
	}
	sigAlgo := c.SignatureAlgorithm.String()
	if sigAlgo == "0" && hasSLHDSAOID(c.Raw) {
		sigAlgo = "SLH-DSA"
	}
	return CertSummary{
		Role:               role,
		Subject:            subj,
		Issuer:             iss,
		PublicKeyAlgorithm: pubAlgo,
		KeyBitsOrCurve:     keyDesc,
		SignatureAlgorithm: sigAlgo,
		NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
		LifetimeDays:       lifetimeDays,
		IsCA:               c.IsCA,
		IsP256CA:           role != "leaf" && isECDSAP256Key(c.PublicKey),
		IsPQ:               isPQCert(c),
	}
}

func describePublicKey(pub any) (algo, desc string) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "ECDSA", "P-256"
		case elliptic.P384():
			return "ECDSA", "P-384"
		case elliptic.P521():
			return "ECDSA", "P-521"
		default:
			return "ECDSA", fmt.Sprintf("%d-bit", k.Curve.Params().BitSize)
		}
	case *rsa.PublicKey:
		return "RSA", fmt.Sprintf("RSA-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519", "Ed25519"
	case *mldsa.PublicKey:
		return "ML-DSA", k.Parameters().String()
	default:
		return "Unknown", fmt.Sprintf("%T", pub)
	}
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
