package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"sort"
	"strings"
	"sync"
	"time"
)

// probeEmailMX checks top MX servers via stdlib net/smtp + Go 1.27 crypto/tls STARTTLS,
// plus passive MTA-STS policy and DANE TLSA pin checks.
func probeEmailMX(ctx context.Context, guard *netGuard, domain string, now time.Time) *MXResult {
	res := &MXResult{Checked: true}

	mxCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	records, err := net.DefaultResolver.LookupMX(mxCtx, domain)
	if err != nil || len(records) == 0 {
		if err != nil {
			res.Error = fmt.Sprintf("no MX records: %v", err)
		}
		return res
	}

	sort.Slice(records, func(i, j int) bool {
		return records[i].Pref < records[j].Pref
	})

	// Probe up to 2 highest-priority MX hosts to keep total scan time fast and polite.
	limit := len(records)
	if limit > 2 {
		limit = 2
	}

	mxGuard := newNetGuard(guard.allowPrivate, 25)
	dialer := mxGuard.dialer(3 * time.Second)

	var validRecs []*net.MX
	for _, rec := range records[:limit] {
		mxHost, herr := CleanHostname(rec.Host, guard.allowPrivate)
		if herr != nil {
			continue
		}
		recCopy := *rec
		recCopy.Host = mxHost
		validRecs = append(validRecs, &recCopy)
	}

	type mxWork struct {
		host MXHostResult
		tlsa []string
	}
	results := make([]mxWork, len(validRecs))
	var wg sync.WaitGroup
	for i, rec := range validRecs {
		wg.Add(1)
		go func(idx int, r *net.MX) {
			defer wg.Done()
			mxHost := strings.TrimRight(strings.ToLower(r.Host), ".")
			hr := probeSingleMX(mxCtx, dialer, mxHost, r.Pref, now)
			tlsas := lookupTLSARecords(mxCtx, fmt.Sprintf("_25._tcp.%s", mxHost))
			results[idx] = mxWork{host: hr, tlsa: tlsas}
		}(i, rec)
	}

	var mtaFound bool
	var mtaMode string
	wg.Add(1)
	go func() {
		defer wg.Done()
		mtaFound, mtaMode = fetchMTASTS(mxCtx, guard, domain)
	}()

	wg.Wait()

	blockedCount := 0
	for _, item := range results {
		if !item.host.Reachable && isTimeoutErrStr(item.host.Error) {
			blockedCount++
		}
		res.Hosts = append(res.Hosts, item.host)
		if len(item.tlsa) > 0 {
			res.DANETLSARecords = append(res.DANETLSARecords, item.tlsa...)
			res.DANERotationHazard = true
		}
	}

	if len(res.Hosts) > 0 && blockedCount == len(res.Hosts) {
		res.Port25Blocked = true
	}

	if mtaFound {
		res.MTASTSFound = true
		res.MTASTSMode = mtaMode
	}

	return res
}

func probeSingleMX(ctx context.Context, dialer *net.Dialer, mxHost string, pref uint16, now time.Time) MXHostResult {
	start := time.Now()
	hr := MXHostResult{
		Host:       mxHost,
		Preference: pref,
	}

	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	conn, err := dialer.DialContext(pctx, "tcp", net.JoinHostPort(mxHost, "25"))
	if err != nil {
		hr.Error = sanitizeProbeErr(err)
		hr.LatencyMs = time.Since(start).Milliseconds()
		return hr
	}
	defer conn.Close()
	setConnDeadline(conn, pctx, 4*time.Second)

	client, err := smtp.NewClient(conn, mxHost)
	if err != nil {
		hr.Error = sanitizeProbeErr(err)
		hr.LatencyMs = time.Since(start).Milliseconds()
		return hr
	}
	defer func() { _ = client.Close() }()

	hr.Reachable = true
	if err := client.Hello("probe.cryptodoom.hazem.sa"); err != nil {
		hr.Error = sanitizeProbeErr(err)
		hr.LatencyMs = time.Since(start).Milliseconds()
		return hr
	}

	if ok, _ := client.Extension("STARTTLS"); !ok {
		hr.STARTTLS = false
		_ = client.Quit()
		hr.LatencyMs = time.Since(start).Milliseconds()
		return hr
	}

	tlsCfg := &tls.Config{
		ServerName:         mxHost,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Audited explicitly below.
	}
	if err := client.StartTLS(tlsCfg); err != nil {
		hr.Error = fmt.Sprintf("STARTTLS failed: %s", sanitizeProbeErr(err))
		hr.LatencyMs = time.Since(start).Milliseconds()
		return hr
	}

	hr.STARTTLS = true
	if state, ok := client.TLSConnectionState(); ok {
		hr.Protocol = tlsVersionString(state.Version)
		hr.NegotiatedGroup = curveName(state.CurveID)
		hr.IsPQHybrid = isPQHybridCurve(state.CurveID)
		certAudit := auditCertificateChain(state.PeerCertificates, mxHost, now)
		hr.HasP256CA = certAudit.HasP256CA
	}
	_ = client.Quit()
	hr.LatencyMs = time.Since(start).Milliseconds()
	return hr
}

func fetchMTASTS(ctx context.Context, guard *netGuard, domain string) (bool, string) {
	client := guard.safeHTTPClient(2500 * time.Millisecond)
	target := fmt.Sprintf("https://mta-sts.%s/.well-known/mta-sts.txt", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return false, ""
	}
	req.Header.Set("User-Agent", "cryptodoom-probe/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return false, ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return false, ""
	}
	var hasVersion bool
	var mode string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		low := strings.ToLower(line)
		if low == "version: stsv1" {
			hasVersion = true
		} else if strings.HasPrefix(low, "mode:") {
			cand := strings.ToLower(strings.TrimSpace(line[5:]))
			if cand == "enforce" || cand == "testing" || cand == "none" {
				mode = cand
			}
		}
	}
	if !hasVersion || mode == "" {
		return false, ""
	}
	return true, mode
}

func isTimeoutErrStr(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded") || strings.Contains(low, "connection refused")
}
