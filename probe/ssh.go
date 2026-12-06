package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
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
	_, _, _, _, clOK, _ := runSSHPreAuthHandshake(ctx, dialer, addr, classicalKEX, 3500*time.Millisecond)
	res.ClassicalFallbackOK = clOK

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
	return banner, advKEX, advHostKeys, negotiated, false, connErr
}

func isPQSSHKEX(kex string) bool {
	return kex == ssh.KeyExchangeMLKEM768X25519 ||
		strings.HasPrefix(kex, "mlkem768") ||
		strings.HasPrefix(kex, "mlkem1024") ||
		strings.HasPrefix(kex, "sntrup761")
}

func isPQSSHHostKey(algo string) bool {
	return strings.HasPrefix(algo, "ssh-mldsa")
}
