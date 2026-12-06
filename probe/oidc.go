package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

var safeJWKTokenRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,40}$`)

type oidcDiscoveryDoc struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

type jwksDoc struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	Use string `json:"use"`
}

// probeOIDC passively inspects /.well-known/openid-configuration and its jwks_uri
// to report classical vs RFC 9964 ("kty": "AKP" / ML-DSA) signing key readiness.
func probeOIDC(ctx context.Context, guard *netGuard, host string, port int) *OIDCResult {
	res := &OIDCResult{Checked: true}

	client := guard.safeHTTPClient(3500 * time.Millisecond)
	discURL := fmt.Sprintf("https://%s/.well-known/openid-configuration", formatURLHost(host, port))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return res
	}
	req.Header.Set("User-Agent", "cryptodoom-probe/1.0")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return res
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return res
	}

	var disc oidcDiscoveryDoc
	if err := json.Unmarshal(body, &disc); err != nil || disc.JWKSURI == "" {
		return res
	}

	res.Discovered = true
	res.Issuer = sanitizeSingleLine(disc.Issuer, 200)
	res.JWKSURI = sanitizeSingleLine(disc.JWKSURI, 300)

	// Validate JWKS URI through strict HTTPS + SSRF hostname policy before fetching.
	jwksURL, err := validateHTTPSURL(disc.JWKSURI, guard.allowPrivate)
	if err != nil {
		res.Error = fmt.Sprintf("blocked jwks_uri: %s", sanitizeProbeErr(err))
		return res
	}

	jReq, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL.String(), nil)
	if err != nil {
		res.Error = sanitizeProbeErr(err)
		return res
	}
	jReq.Header.Set("User-Agent", "cryptodoom-probe/1.0")
	jReq.Header.Set("Accept", "application/json")

	jResp, err := client.Do(jReq)
	if err != nil {
		res.Error = sanitizeProbeErr(err)
		return res
	}
	defer jResp.Body.Close()
	if jResp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("jwks_uri returned HTTP %d", jResp.StatusCode)
		return res
	}

	jBody, err := io.ReadAll(io.LimitReader(jResp.Body, 256*1024))
	if err != nil {
		res.Error = err.Error()
		return res
	}

	var jwks jwksDoc
	if err := json.Unmarshal(jBody, &jwks); err != nil {
		res.Error = fmt.Sprintf("invalid JWKS JSON: %v", err)
		return res
	}

	algSet := make(map[string]struct{})
	classicalSet := make(map[string]struct{})
	for _, k := range jwks.Keys {
		label := formatJWKLabel(k)
		if label == "" {
			continue
		}
		algSet[label] = struct{}{}
		if isPQJWK(k) {
			res.HasPQJWK = true
		} else {
			classicalSet[label] = struct{}{}
		}
	}

	res.KeyAlgorithms = sortedKeys(algSet)
	res.ClassicalOnlyKeys = sortedKeys(classicalSet)
	return res
}

func sanitizeJWKToken(s string) string {
	s = strings.TrimSpace(s)
	if !safeJWKTokenRe.MatchString(s) {
		return ""
	}
	return s
}

func formatJWKLabel(k jwkEntry) string {
	kty := strings.ToUpper(sanitizeJWKToken(k.Kty))
	alg := sanitizeJWKToken(k.Alg)
	crv := sanitizeJWKToken(k.Crv)
	if alg != "" && crv != "" {
		return fmt.Sprintf("%s (%s/%s)", alg, kty, crv)
	}
	if alg != "" {
		if kty != "" {
			return fmt.Sprintf("%s (%s)", alg, kty)
		}
		return alg
	}
	if kty != "" && crv != "" {
		return fmt.Sprintf("%s/%s", kty, crv)
	}
	return kty
}

func isPQJWK(k jwkEntry) bool {
	kty := strings.ToUpper(strings.TrimSpace(k.Kty))
	alg := strings.ToUpper(strings.TrimSpace(k.Alg))
	if kty == "AKP" {
		return true
	}
	return strings.HasPrefix(alg, "ML-DSA") || strings.HasPrefix(alg, "SLH-DSA")
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
