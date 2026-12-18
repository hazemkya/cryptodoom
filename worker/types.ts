import type { ProbeRunner } from "./container.ts";
import type { NCAAssessment } from "./nca.ts";
import type { ProbeCoordinator } from "./probe-coordinator.ts";

export interface RateLimitBinding {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  ASSETS: Fetcher;
  PROBE_RUNNER: DurableObjectNamespace<ProbeRunner>;
  PROBE_COORDINATOR: DurableObjectNamespace<ProbeCoordinator>;
  CHECK_IP_LIMITER: RateLimitBinding;
  USAGE: AnalyticsEngineDataset;
}

export interface ScorePart {
  label?: string;
  score: number;
  max: number;
  detail: string;
}

export interface Finding {
  id: string;
  severity: "fail" | "warn" | "pass" | "info";
  label: string;
  impact: string;
  title: string;
  detail: string;
  fix_href?: string;
  fix_label?: string;
  ref_href?: string;
  ref_label?: string;
}

interface Certificate {
  role: string;
  subject: string;
  issuer: string;
  public_key_algorithm: string;
  key_bits_or_curve: string;
  signature_algorithm: string;
  not_before: string;
  not_after: string;
  lifetime_days: number;
  is_ca: boolean;
  is_p256_ca: boolean;
  is_pq: boolean;
}

interface TLSHandshake {
  cipher_suite: string;
  negotiated_group: string;
}

export interface ProbeReport {
  scope?: string;
  schema_version: string;
  mode?: "web" | "ssh";
  host: string;
  port: number;
  checked_at: string;
  duration_ms: number;
  resolved_ips: string[];
  grade: string;
  score: number;
  status: string;
  status_label: string;
  tone: string;
  verdict: string;
  fix_goal: string;
  breakdown: {
    traffic_encryption: ScorePart;
    certificate_chain: ScorePart;
  };
  tls: {
    reachable: boolean;
    error?: string;
    protocol?: string;
    cipher_suite?: string;
    offered_pq_group: string;
    negotiated_group?: string;
    negotiated_group_id?: string;
    used_classical_fallback?: boolean;
    is_pq_hybrid: boolean;
    is_browser_default_pq: boolean;
    server_prefers_classical_over_pq: boolean;
    pqc_level: string;
    supported_pq_groups?: Array<{
      name: string;
      cipher_suite?: string;
      code_point: string;
      supported: boolean;
      standard: string;
      error?: string;
      /** The check timed out, so `supported` carries no information. */
      inconclusive?: boolean;
    }>;
    classical_tls13_fallback_ok: boolean;
    classical_tls13_fallback?: TLSHandshake;
    classical_tls12_ok: boolean;
    classical_tls12?: TLSHandshake;
    middlebox_mtu_drop: boolean;
    hello_retry_request: boolean;
    tls10_accepted: boolean;
    tls11_accepted: boolean;
    static_rsa_accepted: boolean;
    draft_kyber_accepted: boolean;
    cdn_edge_only: boolean;
    edge_provider?: string;
    edge_caveat?: string;
    alt_svc?: string;
    handshake_ms: number;
    split_rollout_detected: boolean;
    /** Checks that timed out. Their booleans carry no information and are not scored. */
    inconclusive_checks?: string[];
    ip_results?: Array<{
      primary?: boolean;
      cipher_suite?: string;
      ip: string;
      family: string;
      reachable: boolean;
      protocol?: string;
      negotiated_group?: string;
      is_pq_hybrid: boolean;
      latency_ms?: number;
      error?: string;
    }>;
  };
  certificates: {
    private_pki?: boolean;
    verified: boolean;
    verify_error?: string;
    leaf?: Certificate;
    chain?: Certificate[];
    presented_chain?: Certificate[];
    alternate_chains?: Certificate[][];
    has_p256_ca: boolean;
    p256_ca_subjects?: string[];
    has_pq_signature: boolean;
    leaf_lifetime_days: number;
    days_until_expiry: number;
    meets_current_sc081: boolean;
    meets_mar2027_sc081: boolean;
    interim_strength_ok: boolean;
    chrome_p256_cutoff_risk: boolean;
    p256_cutoff: "none" | "renewal" | "breaks";
    weak_signature_algorithms?: string[];
  };
  http3?: {
    cipher_suite?: string;
    advertised: boolean;
    reachable: boolean;
    negotiated_group?: string;
    is_pq_hybrid: boolean;
    classical_fallback_ok: boolean;
    classical_fallback?: TLSHandshake;
    classical_fallback_inconclusive?: boolean;
    udp_fragmentation_suspected: boolean;
    alpn?: string;
    error?: string;
  };
  email_mx?: {
    checked: boolean;
    hosts?: Array<{
      cipher_suite?: string;
      host: string;
      preference: number;
      reachable: boolean;
      starttls: boolean;
      protocol?: string;
      negotiated_group?: string;
      is_pq_hybrid: boolean;
      has_p256_ca: boolean;
      error?: string;
    }>;
    mta_sts_found: boolean;
    mta_sts_mode?: string;
    dane_tlsa_records?: string[];
    dane_rotation_hazard: boolean;
    port_25_blocked?: boolean;
    error?: string;
  };
  ssh?: {
    read_cipher?: string;
    write_cipher?: string;
    checked: boolean;
    reachable: boolean;
    banner?: string;
    negotiated_kex?: string;
    is_pq_kex: boolean;
    classical_fallback_ok: boolean;
    classical_fallback_inconclusive?: boolean;
    classical_fallback?: {
      negotiated_kex: string;
      host_key_algorithm: string;
      read_cipher: string;
      write_cipher: string;
    };
    host_key_algorithm?: string;
    is_pq_host_key: boolean;
    advertised_kex?: string[];
    advertised_host_keys?: string[];
    legacy_experimental_drafts?: string[];
    weak_algorithms?: string[];
    error?: string;
  };
  oidc?: {
    checked: boolean;
    discovered: boolean;
    issuer?: string;
    jwks_uri?: string;
    unconfirmed_keys?: number;
    key_algorithms?: string[];
    has_pq_jwk: boolean;
    classical_only_keys?: string[];
    error?: string;
  };
  dnssec?: {
    checked: boolean;
    signed: boolean;
    validated_ad: boolean;
    algorithms?: string[];
    ds_algorithms?: string[];
    has_tlsa_pins: boolean;
    https_record_h3: boolean;
    error?: string;
  };
  findings: Finding[] | null;
  compliance_profiles: Record<string, { status: string; summary: string }>;
  nca?: NCAAssessment;
  openssl_verify_commands: string[];
}
