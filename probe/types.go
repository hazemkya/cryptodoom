package probe

import (
	"crypto/x509"
	"time"
)

// SchemaVersion identifies the wire JSON schema emitted by the checker API and CLI.
const SchemaVersion = "1.2"

// Request configures a single multi-protocol or standalone SSH readiness check.
type Request struct {
	Mode          string         `json:"mode,omitempty"` // "" or "web" for HTTPS/domain audit; "ssh" for standalone SSH check
	Host          string         `json:"host"`
	Port          int            `json:"port,omitempty"`
	IncludeSSH    bool           `json:"include_ssh,omitempty"`
	IncludeMX     *bool          `json:"include_mx,omitempty"`
	IncludeHTTP3  *bool          `json:"include_http3,omitempty"`
	IncludeOIDC   *bool          `json:"include_oidc,omitempty"`
	IncludeDNSSEC *bool          `json:"include_dnssec,omitempty"`
	AllowPrivate  bool           `json:"-"` // Local CLI only; never populated from untrusted HTTP input.
	PrivateRoots  *x509.CertPool `json:"-"` // Explicit local trust store for the primary certificate path.
	Timeout       time.Duration  `json:"-"`
}

func (r Request) wantMX() bool     { return r.IncludeMX == nil || *r.IncludeMX }
func (r Request) wantHTTP3() bool  { return r.IncludeHTTP3 == nil || *r.IncludeHTTP3 }
func (r Request) wantOIDC() bool   { return r.IncludeOIDC == nil || *r.IncludeOIDC }
func (r Request) wantDNSSEC() bool { return r.IncludeDNSSEC == nil || *r.IncludeDNSSEC }

// Report is the complete, deterministic post-quantum readiness result for a host.
type Report struct {
	Scope                 string                       `json:"scope,omitempty"`
	SchemaVersion         string                       `json:"schema_version"`
	Mode                  string                       `json:"mode,omitempty"`
	Host                  string                       `json:"host"`
	Port                  int                          `json:"port"`
	CheckedAt             string                       `json:"checked_at"`
	DurationMs            int64                        `json:"duration_ms"`
	ResolvedIPs           []string                     `json:"resolved_ips"`
	Grade                 string                       `json:"grade"`
	Score                 int                          `json:"score"`
	Status                string                       `json:"status"`
	StatusLabel           string                       `json:"status_label"`
	Tone                  string                       `json:"tone"`
	Verdict               string                       `json:"verdict"`
	FixGoal               string                       `json:"fix_goal"`
	Breakdown             ScoreBreakdown               `json:"breakdown"`
	TLS                   TLSResult                    `json:"tls"`
	Certificates          CertificateResult            `json:"certificates"`
	HTTP3                 *HTTP3Result                 `json:"http3,omitempty"`
	EmailMX               *MXResult                    `json:"email_mx,omitempty"`
	SSH                   *SSHResult                   `json:"ssh,omitempty"`
	OIDC                  *OIDCResult                  `json:"oidc,omitempty"`
	DNSSEC                *DNSSECResult                `json:"dnssec,omitempty"`
	Findings              []Finding                    `json:"findings"`
	ComplianceProfiles    map[string]ComplianceVerdict `json:"compliance_profiles"`
	NCA                   *NCAAssessment               `json:"nca,omitempty"`
	OpenSSLVerifyCommands []string                     `json:"openssl_verify_commands"`
}

type ScoreBreakdown struct {
	TrafficEncryption ScorePart `json:"traffic_encryption"`
	CertificateChain  ScorePart `json:"certificate_chain"`
}

type ScorePart struct {
	Label  string `json:"label,omitempty"`
	Score  int    `json:"score"`
	Max    int    `json:"max"`
	Detail string `json:"detail"`
}

type TLSResult struct {
	Reachable                    bool            `json:"reachable"`
	Error                        string          `json:"error,omitempty"`
	Protocol                     string          `json:"protocol,omitempty"`
	CipherSuite                  string          `json:"cipher_suite,omitempty"`
	OfferedPQGroup               string          `json:"offered_pq_group"`
	NegotiatedGroup              string          `json:"negotiated_group,omitempty"`
	NegotiatedGroupID            string          `json:"negotiated_group_id,omitempty"`
	UsedClassicalFallback        bool            `json:"used_classical_fallback,omitempty"`
	IsPQHybrid                   bool            `json:"is_pq_hybrid"`
	IsBrowserDefaultPQ           bool            `json:"is_browser_default_pq"`
	ServerPrefersClassicalOverPQ bool            `json:"server_prefers_classical_over_pq"`
	PQCLevel                     string          `json:"pqc_level"`
	SupportedPQGroups            []GroupProbe    `json:"supported_pq_groups"`
	ClassicalTLS13FallbackOK     bool            `json:"classical_tls13_fallback_ok"`
	ClassicalTLS12OK             bool            `json:"classical_tls12_ok"`
	ClassicalTLS13Fallback       *TLSAlgorithms  `json:"classical_tls13_fallback,omitempty"`
	ClassicalTLS12               *TLSAlgorithms  `json:"classical_tls12,omitempty"`
	MiddleboxMTUDrop             bool            `json:"middlebox_mtu_drop"`
	HelloRetryRequest            bool            `json:"hello_retry_request"`
	TLS10Accepted                bool            `json:"tls10_accepted"`
	TLS11Accepted                bool            `json:"tls11_accepted"`
	StaticRSAAccepted            bool            `json:"static_rsa_accepted"`
	DraftKyberAccepted           bool            `json:"draft_kyber_accepted"`
	CDNEdgeOnly                  bool            `json:"cdn_edge_only"`
	EdgeProvider                 string          `json:"edge_provider,omitempty"`
	EdgeCaveat                   string          `json:"edge_caveat,omitempty"`
	AltSvc                       string          `json:"alt_svc,omitempty"`
	HandshakeMs                  int64           `json:"handshake_ms"`
	IPResults                    []IPProbeResult `json:"ip_results,omitempty"`
	SplitRolloutDetected         bool            `json:"split_rollout_detected"`
	// InconclusiveChecks lists checks that timed out. Scoring ignores their
	// boolean results because a timeout cannot establish support or rejection.
	InconclusiveChecks []string `json:"inconclusive_checks,omitempty"`
}

// Check IDs reported in TLSResult.InconclusiveChecks.
const (
	CheckClassicalTLS13Fallback = "classical_tls13_fallback"
	CheckClassicalTLS12         = "classical_tls12"
	CheckTLS10                  = "tls10"
	CheckTLS11                  = "tls11"
	CheckStaticRSA              = "static_rsa"
	CheckDraftKyber             = "draft_kyber"
	CheckPQClientHelloDrop      = "pq_clienthello_drop"
	CheckPQGroupPrefix          = "pq_group:"
)

func (t TLSResult) inconclusive(id string) bool {
	for _, c := range t.InconclusiveChecks {
		if c == id {
			return true
		}
	}
	return false
}

type TLSAlgorithms struct {
	CipherSuite     string `json:"cipher_suite"`
	NegotiatedGroup string `json:"negotiated_group"`
}

type GroupProbe struct {
	CipherSuite string `json:"cipher_suite,omitempty"`
	Name        string `json:"name"`
	CodePoint   string `json:"code_point"`
	Supported   bool   `json:"supported"`
	Standard    string `json:"standard"`
	Error       string `json:"error,omitempty"`
	LatencyMs   int64  `json:"latency_ms,omitempty"`
	// Inconclusive means both attempts timed out; Supported carries no information.
	Inconclusive bool `json:"inconclusive,omitempty"`
}

type IPProbeResult struct {
	Primary         bool   `json:"primary,omitempty"`
	CipherSuite     string `json:"cipher_suite,omitempty"`
	IP              string `json:"ip"`
	Family          string `json:"family"`
	Reachable       bool   `json:"reachable"`
	Protocol        string `json:"protocol,omitempty"`
	NegotiatedGroup string `json:"negotiated_group,omitempty"`
	IsPQHybrid      bool   `json:"is_pq_hybrid"`
	LatencyMs       int64  `json:"latency_ms,omitempty"`
	Error           string `json:"error,omitempty"`
}

type CertificateResult struct {
	PrivatePKI           bool            `json:"private_pki,omitempty"`
	Verified             bool            `json:"verified"`
	VerifyError          string          `json:"verify_error,omitempty"`
	Leaf                 *CertSummary    `json:"leaf,omitempty"`
	Chain                []CertSummary   `json:"chain,omitempty"`
	AlternateChains      [][]CertSummary `json:"alternate_chains,omitempty"`
	PresentedChain       []CertSummary   `json:"presented_chain,omitempty"`
	HasP256CA            bool            `json:"has_p256_ca"`
	P256CASubjects       []string        `json:"p256_ca_subjects,omitempty"`
	HasPQSignature       bool            `json:"has_pq_signature"`
	LeafLifetimeDays     int             `json:"leaf_lifetime_days"`
	DaysUntilExpiry      int             `json:"days_until_expiry"`
	MeetsCurrentSC081    bool            `json:"meets_current_sc081"`
	MeetsMar2027SC081    bool            `json:"meets_mar2027_sc081"`
	InterimStrengthOK    bool            `json:"interim_strength_ok"`
	ChromeP256CutoffRisk bool            `json:"chrome_p256_cutoff_risk"`
	// P256Cutoff says what the Chrome/Edge ECDSA P-256 CA cutoff (p256CACutoff) does to
	// this chain: P256CutoffNone, P256CutoffRenewal (the served leaf expires before the
	// cutoff, so only its renewal must avoid a P-256 CA) or P256CutoffBreaks.
	P256Cutoff              string   `json:"p256_cutoff"`
	WeakSignatureAlgorithms []string `json:"weak_signature_algorithms,omitempty"`
}

type CertSummary struct {
	Role               string `json:"role"`
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	KeyBitsOrCurve     string `json:"key_bits_or_curve"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	NotBefore          string `json:"not_before"`
	NotAfter           string `json:"not_after"`
	LifetimeDays       int    `json:"lifetime_days"`
	IsCA               bool   `json:"is_ca"`
	IsP256CA           bool   `json:"is_p256_ca"`
	IsPQ               bool   `json:"is_pq"`
}

type HTTP3Result struct {
	ClassicalFallback             *TLSAlgorithms `json:"classical_fallback,omitempty"`
	ClassicalFallbackInconclusive bool           `json:"classical_fallback_inconclusive,omitempty"`
	CipherSuite                   string         `json:"cipher_suite,omitempty"`
	Advertised                    bool           `json:"advertised"`
	Reachable                     bool           `json:"reachable"`
	NegotiatedGroup               string         `json:"negotiated_group,omitempty"`
	NegotiatedGroupID             string         `json:"negotiated_group_id,omitempty"`
	IsPQHybrid                    bool           `json:"is_pq_hybrid"`
	ClassicalFallbackOK           bool           `json:"classical_fallback_ok"`
	UDPFragmentationSuspected     bool           `json:"udp_fragmentation_suspected"`
	ALPN                          string         `json:"alpn,omitempty"`
	LatencyMs                     int64          `json:"latency_ms,omitempty"`
	Error                         string         `json:"error,omitempty"`
}

type MXResult struct {
	Checked            bool           `json:"checked"`
	Hosts              []MXHostResult `json:"hosts,omitempty"`
	MTASTSFound        bool           `json:"mta_sts_found"`
	MTASTSMode         string         `json:"mta_sts_mode,omitempty"`
	DANETLSARecords    []string       `json:"dane_tlsa_records,omitempty"`
	DANERotationHazard bool           `json:"dane_rotation_hazard"`
	Port25Blocked      bool           `json:"port_25_blocked,omitempty"`
	Error              string         `json:"error,omitempty"`
}

type MXHostResult struct {
	dialTimedOut    bool
	CipherSuite     string `json:"cipher_suite,omitempty"`
	Host            string `json:"host"`
	Preference      uint16 `json:"preference"`
	Reachable       bool   `json:"reachable"`
	STARTTLS        bool   `json:"starttls"`
	Protocol        string `json:"protocol,omitempty"`
	NegotiatedGroup string `json:"negotiated_group,omitempty"`
	IsPQHybrid      bool   `json:"is_pq_hybrid"`
	HasP256CA       bool   `json:"has_p256_ca"`
	LatencyMs       int64  `json:"latency_ms,omitempty"`
	Error           string `json:"error,omitempty"`
}

type SSHAlgorithms struct {
	NegotiatedKEX    string `json:"negotiated_kex"`
	HostKeyAlgorithm string `json:"host_key_algorithm"`
	ReadCipher       string `json:"read_cipher"`
	WriteCipher      string `json:"write_cipher"`
}

type SSHResult struct {
	ClassicalFallback             *SSHAlgorithms `json:"classical_fallback,omitempty"`
	ClassicalFallbackInconclusive bool           `json:"classical_fallback_inconclusive,omitempty"`
	ReadCipher                    string         `json:"read_cipher,omitempty"`
	WriteCipher                   string         `json:"write_cipher,omitempty"`
	Checked                       bool           `json:"checked"`
	Reachable                     bool           `json:"reachable"`
	Banner                        string         `json:"banner,omitempty"`
	NegotiatedKEX                 string         `json:"negotiated_kex,omitempty"`
	IsPQKEX                       bool           `json:"is_pq_kex"`
	ClassicalFallbackOK           bool           `json:"classical_fallback_ok"`
	HostKeyAlgorithm              string         `json:"host_key_algorithm,omitempty"`
	IsPQHostKey                   bool           `json:"is_pq_host_key"`
	AdvertisedKEX                 []string       `json:"advertised_kex,omitempty"`
	AdvertisedHostKeys            []string       `json:"advertised_host_keys,omitempty"`
	LegacyExperimentalDrafts      []string       `json:"legacy_experimental_drafts,omitempty"`
	WeakAlgorithms                []string       `json:"weak_algorithms,omitempty"`
	LatencyMs                     int64          `json:"latency_ms,omitempty"`
	Error                         string         `json:"error,omitempty"`
}

type OIDCResult struct {
	UnconfirmedKeys   int      `json:"unconfirmed_keys,omitempty"`
	Checked           bool     `json:"checked"`
	Discovered        bool     `json:"discovered"`
	Issuer            string   `json:"issuer,omitempty"`
	JWKSURI           string   `json:"jwks_uri,omitempty"`
	KeyAlgorithms     []string `json:"key_algorithms,omitempty"`
	HasPQJWK          bool     `json:"has_pq_jwk"`
	ClassicalOnlyKeys []string `json:"classical_only_keys,omitempty"`
	Error             string   `json:"error,omitempty"`
}

type DNSSECResult struct {
	Checked       bool     `json:"checked"`
	Signed        bool     `json:"signed"`
	ValidatedAD   bool     `json:"validated_ad"`
	Algorithms    []string `json:"algorithms,omitempty"`
	DSAlgorithms  []string `json:"ds_algorithms,omitempty"`
	HasTLSAPins   bool     `json:"has_tlsa_pins"`
	HTTPSRecordH3 bool     `json:"https_record_h3"`
	Error         string   `json:"error,omitempty"`
}

type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // fail, warn, pass, info
	Label    string `json:"label"`
	Impact   string `json:"impact"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	FixHref  string `json:"fix_href,omitempty"`
	FixLabel string `json:"fix_label,omitempty"`
	RefHref  string `json:"ref_href,omitempty"`
	RefLabel string `json:"ref_label,omitempty"`
}

type ComplianceVerdict struct {
	Status  string `json:"status"` // aligned, interim, incomplete, inconclusive, action_required
	Summary string `json:"summary"`
}
