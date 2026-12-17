package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// kexTapConn wraps a net.Conn to passively inspect the server's initial unencrypted
// SSH-2.0 banner and SSH_MSG_KEXINIT (packet type 20) while golang.org/x/crypto/ssh
// performs the complete real cryptographic handshake through SSH_MSG_NEWKEYS.
type kexTapConn struct {
	net.Conn
	mu           sync.Mutex
	buf          []byte
	banner       string
	bannerDone   bool
	kexParsed    bool
	kexAlgos     []string
	hostKeyAlgos []string
}

func (c *kexTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.kexParsed && len(c.buf) < 64*1024 {
			c.buf = append(c.buf, p[:n]...)
			c.tryParse()
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *kexTapConn) tryParse() {
	for !c.bannerDone {
		idx := bytes.IndexByte(c.buf, '\n')
		if idx < 0 {
			return
		}
		line := strings.TrimSpace(string(c.buf[:idx]))
		c.buf = c.buf[idx+1:]
		if strings.HasPrefix(line, "SSH-") {
			c.banner = sanitizeSingleLine(line, 120)
			c.bannerDone = true
		}
	}

	// Binary packet protocol (RFC 4253 §6): skip SSH_MSG_IGNORE (2) / SSH_MSG_DEBUG (4)
	// packets until SSH_MSG_KEXINIT (20) arrives.
	for !c.kexParsed {
		if len(c.buf) < 6 {
			return
		}
		pktLen := int(binary.BigEndian.Uint32(c.buf[:4]))
		if pktLen < 2 || pktLen > 35000 {
			c.kexParsed = true
			return
		}
		if len(c.buf) < 4+pktLen {
			return
		}
		padLen := int(c.buf[4])
		payloadLen := pktLen - 1 - padLen
		if payloadLen < 1 || 5+payloadLen > len(c.buf) {
			c.kexParsed = true
			return
		}
		payload := c.buf[5 : 5+payloadLen]
		c.buf = c.buf[4+pktLen:]

		msgType := payload[0]
		if msgType == 2 || msgType == 4 { // SSH_MSG_IGNORE / SSH_MSG_DEBUG
			continue
		}
		c.kexParsed = true
		if msgType != 20 || len(payload) < 17 { // SSH_MSG_KEXINIT
			return
		}
		rest := payload[17:]
		kexList, rest, ok := readSSHNameList(rest)
		if !ok {
			return
		}
		hostKeyList, _, ok := readSSHNameList(rest)
		if !ok {
			return
		}
		c.kexAlgos = kexList
		c.hostKeyAlgos = hostKeyList
	}
}

func readSSHNameList(b []byte) ([]string, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n < 0 || len(b) < 4+n {
		return nil, nil, false
	}
	raw := string(b[4 : 4+n])
	rest := b[4+n:]
	if raw == "" {
		return nil, rest, true
	}
	return strings.Split(raw, ","), rest, true
}

var errSSHProbeDone = errors.New("ssh pre-auth probe complete")

// probeSSH runs an explicit opt-in SSH check using golang.org/x/crypto/ssh.
// It completes the full pre-auth key exchange through SSH_MSG_NEWKEYS and reads
// authoritative negotiated algorithms via ClientAuthCallback / AlgorithmsConnMetadata,
// then stops cleanly without attempting credentials.
func probeSSH(ctx context.Context, guard *netGuard, host string, port int) *SSHResult {
	res := &SSHResult{Checked: true}
	if port == 0 {
		port = 22
	}
	start := time.Now()

	sshGuard := newNetGuard(guard.allowPrivate, uint16(port))
	dialer := sshGuard.dialer(4 * time.Second)
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// 1. Default PQ-preferring handshake (mlkem768x25519-sha256 is top of x/crypto/ssh defaults).
	banner, advKEX, advHostKeys, negAlgos, kexCompleted, err := runSSHPreAuthHandshake(
		ctx, dialer, addr, nil, 4500*time.Millisecond,
	)
	res.LatencyMs = time.Since(start).Milliseconds()
	res.Banner = banner
	res.AdvertisedKEX = advKEX
	res.AdvertisedHostKeys = advHostKeys

	if !kexCompleted && err != nil {
		res.Error = sanitizeProbeErr(err)
		if banner != "" {
			res.Reachable = true
		}
		return res
	}

	res.Reachable = true
	res.NegotiatedKEX = negAlgos.KeyExchange
	res.ReadCipher, res.WriteCipher = negAlgos.Read.Cipher, negAlgos.Write.Cipher
	res.HostKeyAlgorithm = negAlgos.HostKey
	res.IsPQKEX = isPQSSHKEX(res.NegotiatedKEX)
	res.IsPQHostKey = isPQSSHHostKey(res.HostKeyAlgorithm)

	// Flag experimental 10.4-10.5 @openssh.com ML-DSA names and weak SHA-1 algorithms.
	for _, a := range advKEX {
		if strings.Contains(a, "diffie-hellman-group1-sha1") || strings.Contains(a, "group14-sha1") || strings.Contains(a, "group-exchange-sha1") {
			res.WeakAlgorithms = append(res.WeakAlgorithms, a)
		}
	}
	for _, a := range advHostKeys {
		if strings.HasPrefix(a, "ssh-mldsa") && strings.HasSuffix(a, "@openssh.com") {
			res.LegacyExperimentalDrafts = append(res.LegacyExperimentalDrafts, a)
		}
		if a == "ssh-dss" || a == "ssh-rsa" {
			res.WeakAlgorithms = append(res.WeakAlgorithms, a)
		}
	}

	// 2. Classical KEX fallback check (proves non-PQ SSH clients can still connect).
	classicalKEX := []string{
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384,
		ssh.KeyExchangeDH14SHA256,
	}
	_, _, _, fallback, clOK, clErr := runSSHPreAuthHandshake(ctx, dialer, addr, classicalKEX, 3500*time.Millisecond)
	res.ClassicalFallbackOK = clOK && fallback.KeyExchange != ""
	if res.ClassicalFallbackOK {
		res.ClassicalFallback = &SSHAlgorithms{fallback.KeyExchange, fallback.HostKey, fallback.Read.Cipher, fallback.Write.Cipher}
	} else {
		res.ClassicalFallbackInconclusive = clOK || isTimeoutErr(clErr) || ctx.Err() != nil
	}

	return res
}

func runSSHPreAuthHandshake(
	ctx context.Context,
	dialer *net.Dialer,
	addr string,
	kexAlgos []string,
	timeout time.Duration,
) (banner string, advKEX []string, advHostKeys []string, negotiated ssh.NegotiatedAlgorithms, kexCompleted bool, err error) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		return "", nil, nil, ssh.NegotiatedAlgorithms{}, false, err
	}
	defer rawConn.Close()
	setConnDeadline(rawConn, pctx, timeout)

	stopCancel := context.AfterFunc(pctx, func() {
		_ = rawConn.Close()
	})
	defer stopCancel()

	tap := &kexTapConn{Conn: rawConn}

	var authSawAlgos bool
	var fallbackHostKey string
	cfg := &ssh.ClientConfig{
		User:    "cryptodoom-probe",
		Auth:    []ssh.AuthMethod{},
		Timeout: timeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fallbackHostKey = key.Type()
			return nil
		},
		AuthCallback: func(ac *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			negotiated = ac.Algorithms
			authSawAlgos = true
			return nil, errSSHProbeDone
		},
	}
	if len(kexAlgos) > 0 {
		cfg.Config.KeyExchanges = kexAlgos
	}

	conn, _, _, connErr := ssh.NewClientConn(tap, addr, cfg)
	if conn != nil {
		if algConn, ok := conn.(ssh.AlgorithmsConnMetadata); ok && !authSawAlgos {
			negotiated = algConn.Algorithms()
			authSawAlgos = true
		}
		_ = conn.Close()
	}

	tap.mu.Lock()
	banner = tap.banner
	advKEX = tap.kexAlgos
	advHostKeys = tap.hostKeyAlgos
	tap.mu.Unlock()

	if negotiated.HostKey == "" {
		negotiated.HostKey = fallbackHostKey
	}

	if authSawAlgos || errors.Is(connErr, errSSHProbeDone) || (connErr == nil && fallbackHostKey != "") {
		return banner, advKEX, advHostKeys, negotiated, true, nil
	}
	if pctx.Err() != nil {
		connErr = pctx.Err()
	}
	return banner, advKEX, advHostKeys, negotiated, false, connErr
}

func isPQSSHKEX(kex string) bool {
	return kex == ssh.KeyExchangeMLKEM768X25519 ||
		strings.HasPrefix(kex, "mlkem768") ||
		strings.HasPrefix(kex, "mlkem1024") ||
		strings.HasPrefix(kex, "sntrup761")
}

func isMLKEMSSHKEX(kex string) bool {
	return kex == ssh.KeyExchangeMLKEM768X25519 ||
		strings.HasPrefix(kex, "mlkem768") ||
		strings.HasPrefix(kex, "mlkem1024")
}

func isPQSSHHostKey(algo string) bool {
	return strings.HasPrefix(algo, "ssh-mldsa") && !strings.HasSuffix(algo, "@openssh.com")
}

// CheckSSH executes a standalone, SSRF-protected pre-auth SSH post-quantum check
// against a hostname, public IPv4/IPv6 address, or host:port and returns a scored Report.
func CheckSSH(ctx context.Context, req Request) (*Report, error) {
	start := time.Now()
	now := start.UTC()

	host, port, err := CleanSSHTarget(req.Host, req.Port, req.AllowPrivate)
	if err != nil {
		return nil, err
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 14 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var allowedPorts []uint16
	if !req.AllowPrivate {
		allowedPorts = []uint16{uint16(port)}
	}
	guard := newNetGuard(req.AllowPrivate, allowedPorts...)

	ips, resolveErr := guard.resolveSafeIPs(runCtx, host, uint16(port))
	if resolveErr != nil && isBlockedOrInvalid(resolveErr) {
		return nil, resolveErr
	}

	ipStrings := make([]string, 0, len(ips))
	for _, ip := range ips {
		ipStrings = append(ipStrings, ip.String())
	}

	targetDisplay := host
	if port != 22 {
		targetDisplay = net.JoinHostPort(host, strconv.Itoa(port))
	}

	report := &Report{
		SchemaVersion: SchemaVersion,
		Mode:          "ssh",
		Host:          host,
		Port:          port,
		CheckedAt:     now.Format(time.RFC3339),
		ResolvedIPs:   ipStrings,
		OpenSSLVerifyCommands: []string{
			fmt.Sprintf("ssh -vvv -o BatchMode=yes -o PreferredAuthentications=none -o KexAlgorithms=mlkem768x25519-sha256 -p %d %s 2>&1 | grep -E 'kex: algorithm|host key algorithm'", port, host),
			fmt.Sprintf("ssh -vvv -o BatchMode=yes -o PreferredAuthentications=none -o KexAlgorithms=curve25519-sha256 -p %d %s 2>&1 | grep -E 'kex: algorithm'", port, host),
		},
	}

	defer assessNCA(report)
	if resolveErr != nil {
		report.SSH = &SSHResult{
			Checked: true,
			Error:   resolveErr.Error(),
		}
		report.DurationMs = time.Since(start).Milliseconds()
		scoreSSHReport(report, targetDisplay)
		return report, nil
	}

	sshRes := probeSSH(runCtx, guard, host, port)
	report.SSH = sshRes
	report.DurationMs = time.Since(start).Milliseconds()
	scoreSSHReport(report, targetDisplay)
	return report, nil
}

func sshIncompleteFinding(s *SSHResult) Finding {
	if s.NegotiatedKEX != "" {
		return Finding{
			ID: "ssh-fallback-incomplete", Severity: "info", Label: "Inconclusive", Impact: "SSH",
			Title: "Classical SSH fallback is unconfirmed", Detail: "Retry the fallback check before changing algorithms.",
		}
	}
	return Finding{
		ID: "ssh-incomplete", Severity: "info", Label: "Inconclusive", Impact: "Not scored",
		Title:  "SSH key exchange did not complete",
		Detail: "Confirm reachability and repeat the handshake before assessing algorithms or fallback.",
	}
}

func scoreSSHReport(r *Report, targetDisplay string) {
	s := r.SSH
	if s == nil {
		s = &SSHResult{Checked: true, Error: "SSH probe did not run"}
		r.SSH = s
	}

	var (
		kexScore     int
		hostKeyScore int
		capF         bool
		kexNotes     []string
		hostKeyNotes []string
		findings     = []Finding{}
		fixActions   []string
	)

	if s.Reachable && s.NegotiatedKEX == "" {
		r.Status, r.StatusLabel, r.Tone = "incomplete", "Incomplete", "warn"
		r.Grade, r.Score = "", 0
		r.Verdict = fmt.Sprintf("SSH responded on %s. Key exchange did not complete, so no grade is available.", targetDisplay)
		r.FixGoal = "check why SSH key exchange did not complete and retry before changing algorithms"
		r.Breakdown = ScoreBreakdown{
			TrafficEncryption: ScorePart{Label: "Key exchange", Max: 60, Detail: "Key exchange unconfirmed."},
			CertificateChain:  ScorePart{Label: "Host keys and hygiene", Max: 40, Detail: "Host key and fallback unconfirmed."},
		}
		r.Findings = []Finding{sshIncompleteFinding(s)}
		r.ComplianceProfiles = buildSSHComplianceProfiles(r)
		return
	}
	if !s.Reachable {
		r.Score = 0
		r.Grade = "F"
		r.Status = "unreachable"
		r.StatusLabel = "Unreachable"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("Could not complete an SSH handshake on %s (%s).", targetDisplay, nonEmpty(s.Error, "connection failed"))
		r.FixGoal = "verify SSH reachability and retry before changing algorithms"
		r.Breakdown = ScoreBreakdown{
			TrafficEncryption: ScorePart{
				Label:  "Key exchange",
				Score:  0,
				Max:    60,
				Detail: fmt.Sprintf("SSH port %d unreachable (%s).", r.Port, nonEmpty(s.Error, "connection failed")),
			},
			CertificateChain: ScorePart{
				Label:  "Host keys and hygiene",
				Score:  0,
				Max:    40,
				Detail: "Host keys could not be inspected because SSH did not complete key exchange.",
			},
		}
		r.Findings = []Finding{{
			ID:       "ssh-unreachable",
			Severity: "fail",
			Label:    "Unreachable",
			Impact:   "0 / 100",
			Title:    fmt.Sprintf("SSH port %d did not respond on %s", r.Port, r.Host),
			Detail:   nonEmpty(s.Error, "Connection timed out or was refused. Confirm the host/IP and port, or run the local cryptodoom CLI with --allow-private for private/VPN SSH hosts."),
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "SSH migration guide",
		}}
		r.ComplianceProfiles = buildSSHComplianceProfiles(r)
		return
	}

	// --- Pillar 1: SSH Key Exchange (60 points) ---
	switch {
	case isMLKEMSSHKEX(s.NegotiatedKEX):
		kexScore = 50
		kexNotes = append(kexNotes, fmt.Sprintf("Negotiated %s (RFC 10042 hybrid ML-KEM)", s.NegotiatedKEX))
	case s.IsPQKEX:
		kexScore = 42
		kexNotes = append(kexNotes, fmt.Sprintf("Negotiated pre-NIST hybrid %s", s.NegotiatedKEX))
		findings = append(findings, Finding{
			ID:       "ssh-prenist-sntrup",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-8 pts",
			Title:    fmt.Sprintf("SSH negotiated pre-NIST hybrid %s instead of ML-KEM", s.NegotiatedKEX),
			Detail:   "Streamlined NTRU Prime is not a NIST FIPS 203 standard. Upgrade to OpenSSH 10.0+ (10.6 recommended) so RFC 10042 mlkem768x25519-sha256 is negotiated by default.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "SSH migration guide",
		})
		fixActions = append(fixActions, "upgrade SSH to negotiate RFC 10042 mlkem768x25519-sha256")
	default:
		kexScore = 10
		kexNotes = append(kexNotes, fmt.Sprintf("Classical KEX only (%s)", nonEmpty(s.NegotiatedKEX, "unknown")))
		findings = append(findings, Finding{
			ID:       "ssh-classical-kex",
			Severity: "fail",
			Label:    "Vulnerable",
			Impact:   "-40 pts",
			Title:    fmt.Sprintf("SSH negotiated classical key exchange (%s)", nonEmpty(s.NegotiatedKEX, "unknown")),
			Detail:   "Recorded SSH sessions using classical-only key exchange can be decrypted later. Upgrade to OpenSSH 10.6 (or Go golang.org/x/crypto/ssh v0.38.0+ built with Go 1.24+) to enable RFC 10042 mlkem768x25519-sha256 by default.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "SSH migration guide",
		})
		fixActions = append(fixActions, "enable RFC 10042 mlkem768x25519-sha256 SSH key exchange")
	}

	if s.ClassicalFallbackInconclusive {
		findings = append(findings, sshIncompleteFinding(s))
		kexNotes = append(kexNotes, "classical fallback unconfirmed")
		fixActions = append(fixActions, "repeat the inconclusive SSH fallback check")
	} else if s.ClassicalFallbackOK {
		kexScore += 10
		kexNotes = append(kexNotes, "classical fallback OK")
	} else {
		kexNotes = append(kexNotes, "classical KEX fallback failed")
		findings = append(findings, Finding{
			ID:       "ssh-classical-fallback-failed",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-10 pts",
			Title:    "Classical SSH key-exchange fallback failed",
			Detail:   "Older SSH clients without post-quantum support could not negotiate curve25519-sha256 or standard ECDH/DH fallback.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "SSH migration guide",
		})
		fixActions = append(fixActions, "keep classical curve25519-sha256 KEX fallback enabled")
	}

	var weakKEX, weakHostKeys []string
	for _, alg := range s.WeakAlgorithms {
		if strings.Contains(alg, "diffie-hellman") {
			weakKEX = append(weakKEX, alg)
		} else {
			weakHostKeys = append(weakHostKeys, alg)
		}
	}

	if len(weakKEX) > 0 {
		kexScore = max(0, kexScore-12)
		kexNotes = append(kexNotes, "weak SHA-1 KEX advertised")
		findings = append(findings, Finding{
			ID:       "ssh-weak-kex",
			Severity: "fail",
			Label:    "Weak KEX",
			Impact:   "-12 pts",
			Title:    fmt.Sprintf("Weak SHA-1 SSH key exchange advertised (%s)", strings.Join(weakKEX, ", ")),
			Detail:   "Remove SHA-1 Diffie-Hellman groups from KexAlgorithms in sshd_config.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "SSH hardening steps",
		})
		fixActions = append(fixActions, "remove weak SHA-1 SSH key exchange algorithms")
	}

	// --- Pillar 2: Host Keys & Hygiene (40 points) ---
	switch {
	case s.IsPQHostKey:
		hostKeyScore = 40
		hostKeyNotes = append(hostKeyNotes, fmt.Sprintf("Post-quantum host key (%s)", s.HostKeyAlgorithm))
	case s.HostKeyAlgorithm == "ssh-dss" || s.HostKeyAlgorithm == "ssh-rsa":
		hostKeyScore = 12
		if s.HostKeyAlgorithm == "ssh-dss" {
			capF = true
		}
		hostKeyNotes = append(hostKeyNotes, fmt.Sprintf("Weak negotiated host key (%s)", s.HostKeyAlgorithm))
	default:
		hostKeyScore = 36
		hostKeyNotes = append(hostKeyNotes, fmt.Sprintf("Modern classical host key (%s)", nonEmpty(s.HostKeyAlgorithm, "unknown")))
		findings = append(findings, Finding{
			ID:       "ssh-classical-hostkey-interim",
			Severity: "info",
			Label:    "Interim",
			Impact:   "36 / 40",
			Title:    fmt.Sprintf("Host key uses classical %s (acceptable interim posture)", nonEmpty(s.HostKeyAlgorithm, "unknown")),
			Detail:   "Hybrid PQ key exchange protects session confidentiality today. Plan OpenSSH 10.6 ssh-mldsa44-ed25519 host keys ahead of the 2030 signature transition.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "OpenSSH 10.6 guide",
		})
	}

	if len(s.LegacyExperimentalDrafts) > 0 {
		hostKeyScore = max(0, hostKeyScore-10)
		hostKeyNotes = append(hostKeyNotes, "deprecated @openssh.com ML-DSA drafts advertised")
		findings = append(findings, Finding{
			ID:       "ssh-experimental-mldsa",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-10 pts",
			Title:    "Deprecated OpenSSH 10.4 and 10.5 experimental @openssh.com ML-DSA algorithm advertised",
			Detail:   "Found " + strings.Join(s.LegacyExperimentalDrafts, ", ") + ". OpenSSH 10.6 dropped the experimental @openssh.com suffix (ssh-mldsa44-ed25519, IETF draft-ietf-sshm-composite-sigs) and no longer recognises the old names.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "OpenSSH 10.6 guide",
		})
		fixActions = append(fixActions, "replace deprecated @openssh.com experimental ML-DSA host keys with ssh-mldsa44-ed25519")
	}

	if len(weakHostKeys) > 0 {
		hostKeyScore = max(0, hostKeyScore-12)
		for _, k := range weakHostKeys {
			if k == "ssh-dss" {
				capF = true
			}
		}
		hostKeyNotes = append(hostKeyNotes, fmt.Sprintf("weak host key algorithms advertised (%s)", strings.Join(weakHostKeys, ", ")))
		findings = append(findings, Finding{
			ID:       "ssh-weak-hostkeys",
			Severity: "warn",
			Label:    "Warning",
			Impact:   "-12 pts",
			Title:    fmt.Sprintf("Legacy weak host key algorithm advertised (%s)", strings.Join(weakHostKeys, ", ")),
			Detail:   "Disable SHA-1 ssh-rsa and DSA ssh-dss host key algorithms in sshd_config; prefer ssh-ed25519, rsa-sha2-512, and OpenSSH 10.6 ssh-mldsa44-ed25519.",
			FixHref:  "/guides/ssh-openssh-and-libs-pqc.md",
			FixLabel: "SSH hardening steps",
		})
		fixActions = append(fixActions, "disable weak ssh-rsa and ssh-dss host key algorithms")
	}

	total := kexScore + hostKeyScore
	grade := computeGrade(total, s.IsPQHostKey, capF)

	r.Score = total
	r.Grade = grade
	r.Breakdown = ScoreBreakdown{
		TrafficEncryption: ScorePart{
			Label:  "Key exchange",
			Score:  kexScore,
			Max:    60,
			Detail: strings.Join(kexNotes, "; ") + ".",
		},
		CertificateChain: ScorePart{
			Label:  "Host keys and hygiene",
			Score:  hostKeyScore,
			Max:    40,
			Detail: strings.Join(hostKeyNotes, "; ") + ".",
		},
	}
	r.Findings = findings
	r.ComplianceProfiles = buildSSHComplianceProfiles(r)

	switch {
	case s.ClassicalFallbackInconclusive && s.IsPQKEX && !capF:
		r.Status, r.StatusLabel, r.Tone = "incomplete", "Incomplete", "warn"
		r.Verdict = fmt.Sprintf("SSH on %s negotiated %s. Classical fallback is unconfirmed.", targetDisplay, s.NegotiatedKEX)
	case (grade == "A+" || grade == "A") && r.ComplianceProfiles["commercial_nist"].Status == "aligned":
		r.Status = "ready"
		r.StatusLabel = "Ready"
		r.Tone = "pass"
		r.Verdict = fmt.Sprintf("SSH on %s negotiates %s with %s host key and classical fallback.", targetDisplay, s.NegotiatedKEX, nonEmpty(s.HostKeyAlgorithm, "modern"))
	case grade == "A" || grade == "B" || grade == "C":
		r.Status = "partial"
		r.StatusLabel = "Partial"
		r.Tone = "warn"
		r.Verdict = fmt.Sprintf("SSH on %s negotiated %s. Review the remaining findings.", targetDisplay, s.NegotiatedKEX)
	case !s.IsPQKEX:
		r.Status = "vulnerable"
		r.StatusLabel = "Vulnerable"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("SSH on %s negotiates classical %s only. Recorded sessions can be decrypted later.", targetDisplay, nonEmpty(s.NegotiatedKEX, "key exchange"))
	default:
		r.Status = "vulnerable"
		r.StatusLabel = "Hygiene failure"
		r.Tone = "fail"
		r.Verdict = fmt.Sprintf("SSH on %s negotiates %s, but weak host key or KEX hygiene capped the score at %d/100.", targetDisplay, s.NegotiatedKEX, total)
	}

	if len(fixActions) > 0 {
		r.FixGoal = strings.Join(fixActions, " and ")
	} else {
		r.FixGoal = "audit internal SSH bastions, user keys, and OpenSSH 10.6 ssh-mldsa44-ed25519 host key rollout (RFC 10042 key exchange already passes)"
	}

}

func buildSSHComplianceProfiles(r *Report) map[string]ComplianceVerdict {
	s := r.SSH
	profiles := make(map[string]ComplianceVerdict, 3)

	if s == nil || !s.Reachable {
		msg := "SSH target was unreachable. Verify host, port, and firewall rules, or run the local cryptodoom CLI for private/VPN SSH hosts."
		profiles["commercial_nist"] = ComplianceVerdict{Status: "action_required", Summary: msg}
		profiles["eu_uk_au"] = ComplianceVerdict{Status: "action_required", Summary: msg}
		profiles["us_cnsa2"] = ComplianceVerdict{Status: "action_required", Summary: msg}
		return profiles
	}

	if s.NegotiatedKEX == "" {
		for _, name := range []string{"commercial_nist", "eu_uk_au", "us_cnsa2"} {
			profiles[name] = ComplianceVerdict{Status: "inconclusive", Summary: "SSH key exchange did not complete. Retry before evaluating the algorithms."}
		}
		return profiles
	}
	cleanHygiene := len(s.WeakAlgorithms) == 0 && len(s.LegacyExperimentalDrafts) == 0 && s.ClassicalFallbackOK
	if isMLKEMSSHKEX(s.NegotiatedKEX) && cleanHygiene {
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "aligned",
			Summary: "Negotiates RFC 10042 hybrid ML-KEM-768 SSH key exchange with clean hygiene; plan OpenSSH 10.6 ssh-mldsa44-ed25519 host keys ahead of 2030.",
		}
	} else {
		profiles["commercial_nist"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "Upgrade to OpenSSH 10.6 for RFC 10042 mlkem768x25519-sha256 key exchange and remove weak SHA-1 or deprecated @openssh.com algorithms.",
		}
	}

	// Policy profiles judge what the server offers, not only what the probe negotiated:
	// x/crypto's client only speaks mlkem768x25519-sha256 and prefers classical host keys
	// over ML-DSA, so a server offering ML-KEM-1024 or an ML-DSA-87 host key would never
	// show it in the negotiated algorithms.
	advKEX := s.AdvertisedKEX
	if len(advKEX) == 0 && s.NegotiatedKEX != "" {
		advKEX = []string{s.NegotiatedKEX}
	}
	advHostKeys := s.AdvertisedHostKeys
	if len(advHostKeys) == 0 && s.HostKeyAlgorithm != "" {
		advHostKeys = []string{s.HostKeyAlgorithm}
	}
	offersKEX := func(match func(string) bool) bool {
		for _, a := range advKEX {
			if match(a) {
				return true
			}
		}
		return false
	}
	pqKEX := s.IsPQKEX || offersKEX(isMLKEMSSHKEX)
	cat5KEX := offersKEX(func(a string) bool { return strings.HasPrefix(a, "mlkem1024") })
	nistCurveKEX := offersKEX(func(a string) bool { return isMLKEMSSHKEX(a) && strings.Contains(a, "nistp") })
	mldsa87HostKey := false
	for _, a := range advHostKeys {
		if a == ssh.KeyAlgoMLDSA87 {
			mldsa87HostKey = true
		}
	}

	// ASD ISM (https://www.cyber.gov.au/ism/latest/guidelines-for-cryptography, December 2026
	// release) approves DH, ECDH, ECDSA, ML-DSA (65 or 87), ML-KEM and RSA only: EdDSA and
	// ML-DSA-44 are not approved at all, RSA/ECDSA/ML-KEM-768/ML-DSA-65 stop being approved
	// after 2030, and hybrids are "not recommended; however, it is not prohibited".
	// BSI TR-02102-4 (2026-01) only says it intends to recommend the NIST-curve hybrids once
	// their RFC is adopted.
	if pqKEX && cleanHygiene {
		eu := "Hybrid ML-KEM SSH key exchange follows EU and UK hybrid recommendations"
		if nistCurveKEX {
			eu = "Hybrid ML-KEM SSH key exchange, including a NIST-curve hybrid that BSI TR-02102-4 (2026-01) says it intends to recommend once its RFC is adopted, follows EU and UK hybrid recommendations"
		}
		au := "; Australia's ASD ISM does not approve Ed25519 or ML-DSA-44 host keys at all, stops approving RSA, ECDSA"
		if !cat5KEX {
			au += ", ML-KEM-768"
		}
		au += " and ML-DSA-65 after 2030, and does not recommend hybrids (target ML-KEM-1024 and ML-DSA-87)."
		profiles["eu_uk_au"] = ComplianceVerdict{
			Status:  "interim",
			Summary: eu + au,
		}
	} else {
		profiles["eu_uk_au"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "Enable hybrid ML-KEM SSH key exchange (RFC 10042 mlkem768x25519-sha256) and remove weak algorithms ahead of EU, UK, and Australian 2027-2031 milestones.",
		}
	}

	noWeak := len(s.WeakAlgorithms) == 0
	if s.ClassicalFallbackInconclusive && noWeak && len(s.LegacyExperimentalDrafts) == 0 {
		v := ComplianceVerdict{Status: "inconclusive", Summary: "Classical SSH fallback is unconfirmed. Repeat the check."}
		if isMLKEMSSHKEX(s.NegotiatedKEX) {
			profiles["commercial_nist"] = v
		}
		if pqKEX {
			profiles["eu_uk_au"] = v
		}
	}
	switch {
	case !pqKEX:
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "No post-quantum SSH key exchange offered. CNSA 2.0 NSS acquisitions require Category 5 (ML-KEM-1024 key exchange, ML-DSA-87 signatures) starting 1 Jan 2027.",
		}
	case cat5KEX && mldsa87HostKey && noWeak:
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "aligned",
			Summary: "Server offers ML-KEM-1024 key exchange and an ML-DSA-87 host key, the CNSA 2.0 Category 5 algorithms.",
		}
	case cat5KEX && noWeak:
		// CNSA 2.0 requires ML-DSA-87; ML-DSA-44/65 and composites with Ed25519 are not CNSA algorithms.
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "interim",
			Summary: fmt.Sprintf("Server offers ML-KEM-1024 key exchange (CNSA 2.0 Category 5), but no ML-DSA-87 host key (offers %s), which CNSA 2.0 requires for signatures.", nonEmpty(strings.Join(advHostKeys, ", "), "unknown")),
		}
	default:
		// ML-KEM-768 hybrids (or ML-KEM-1024 alongside weak algorithms) are not CNSA 2.0, as on TLS.
		profiles["us_cnsa2"] = ComplianceVerdict{
			Status:  "action_required",
			Summary: "CNSA 2.0 NSS acquisitions require Category 5 (ML-KEM-1024 / ML-DSA-87) starting 1 Jan 2027; commercial OpenSSH defaults use Category 3 mlkem768x25519-sha256.",
		}
	}

	return profiles
}
