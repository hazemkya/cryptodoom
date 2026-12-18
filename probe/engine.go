package probe

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// Check executes a complete, SSRF-protected, bounded multi-protocol post-quantum
// readiness check against req.Host and returns a scored Report.
func Check(ctx context.Context, req Request) (*Report, error) {
	start := time.Now()
	now := start.UTC()

	host, err := CleanHostname(req.Host, req.AllowPrivate)
	if err != nil {
		return nil, err
	}

	port := req.Port
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 || (!req.AllowPrivate && port != 443) {
		return nil, fmt.Errorf("%w: invalid HTTPS port %d (hosted checks require 443)", ErrInvalidHost, port)
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 14 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	allowedPorts := []uint16{uint16(port)}
	if req.AllowPrivate {
		allowedPorts = nil
	}
	guard := newNetGuard(req.AllowPrivate, allowedPorts...)

	ips, resolveErr := guard.resolveSafeIPs(runCtx, host, uint16(port))
	if resolveErr != nil {
		// Propagate hard SSRF blocks directly so callers return HTTP 400/422 instead of a fake probe error.
		if isBlockedOrInvalid(resolveErr) {
			return nil, resolveErr
		}
	}

	ipStrings := make([]string, 0, len(ips))
	for _, ip := range ips {
		ipStrings = append(ipStrings, ip.String())
	}

	report := &Report{
		SchemaVersion: SchemaVersion,
		Host:          host,
		Port:          port,
		CheckedAt:     now.Format(time.RFC3339),
		ResolvedIPs:   ipStrings,
	}

	defer assessNCA(report)
	if req.AllowPrivate {
		report.Scope = "Private access enabled. MX and DNSSEC skipped. The primary certificate uses system trust and public browser rules unless --private-ca is set."
		if req.PrivateRoots != nil {
			report.Scope = "Private access enabled. MX and DNSSEC skipped. The primary certificate uses only the supplied private CA bundle. Public browser deadlines are excluded."
		}
	}
	if resolveErr != nil {
		report.TLS = TLSResult{
			OfferedPQGroup: "X25519MLKEM768 (0x11EC)",
			PQCLevel:       "classical_only",
			Error:          "Host lookup failed",
		}
		report.DurationMs = time.Since(start).Milliseconds()
		scoreReport(report)
		return report, nil
	}

	// Run primary TLS/cert audit and auxiliary protocol checks concurrently.
	var (
		tlsRes    TLSResult
		certRes   CertificateResult
		dnssecRes *DNSSECResult
		mxRes     *MXResult
		sshRes    *SSHResult
		oidcRes   *OIDCResult
		wg        sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		tlsRes, certRes = probeTLSAndCerts(runCtx, guard, host, port, ips, now, req.PrivateRoots)
	}()

	// Auxiliary public-DNS/protocol probes skip raw IP literals (local CLI) where DNS/MX/OIDC don't apply.
	_, ipErr := netip.ParseAddr(host)
	isIP := ipErr == nil

	if req.wantDNSSEC() && !isIP && !req.AllowPrivate {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dnssecRes = probeDNSSEC(runCtx, host, port)
		}()
	}

	if req.wantMX() && !isIP && !req.AllowPrivate {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mxRes = probeEmailMX(runCtx, guard, host, now)
		}()
	}

	if req.IncludeSSH {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sshRes = probeSSH(runCtx, guard, host, 22)
		}()
	}

	if req.wantOIDC() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			oidcRes = probeOIDC(runCtx, guard, host, port)
		}()
	}

	wg.Wait()

	// HTTP/3 QUIC probe runs if Alt-Svc or DNS HTTPS SVCB advertised h3 (or explicitly requested).
	var h3Res *HTTP3Result
	h3Advertised := advertisesHTTP3(tlsRes.AltSvc, dnssecRes != nil && dnssecRes.HTTPSRecordH3)
	if req.wantHTTP3() && len(ips) > 0 && h3Advertised {
		h3Res = probeHTTP3(runCtx, guard, host, port, ips[0], true)
	} else if req.wantHTTP3() {
		h3Res = &HTTP3Result{Advertised: false}
	}

	report.TLS = tlsRes
	report.Certificates = certRes
	report.HTTP3 = h3Res
	report.EmailMX = mxRes
	report.SSH = sshRes
	report.OIDC = oidcRes
	report.DNSSEC = dnssecRes
	report.DurationMs = time.Since(start).Milliseconds()

	scoreReport(report)
	return report, nil
}

func isBlockedOrInvalid(err error) bool {
	return errors.Is(err, ErrInvalidHost) || errors.Is(err, ErrBlockedTarget)
}
