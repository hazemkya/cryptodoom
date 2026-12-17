package probe

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const defaultDNSResolver = "1.1.1.1:53"

// probeDNSSEC passively inspects DNSKEY, DS, AD validation status, HTTPS SVCB (ALPN h3),
// and _443._tcp.<host> DANE TLSA records using github.com/miekg/dns.
func probeDNSSEC(ctx context.Context, host string, port int) *DNSSECResult {
	res := &DNSSECResult{Checked: true}

	client := &dns.Client{
		Net:     "udp",
		Timeout: 2500 * time.Millisecond,
	}

	fqdn := dns.Fqdn(host)
	zoneApex := fqdn
	lookup := func(name string, typ uint16) *dns.Msg {
		msg, err := dnsExchangeDO(ctx, client, name, typ)
		if err != nil || msg == nil || msg.Truncated || msg.Rcode != dns.RcodeSuccess {
			res.Error = "DNSSEC lookup incomplete"
			return nil
		}
		return msg
	}

	// 1. Query DNSKEY on host; for subdomains (NODATA), follow the Authority SOA owner name to the zone apex.
	if msg := lookup(fqdn, dns.TypeDNSKEY); msg != nil {
		algSet := make(map[string]struct{})
		for _, rr := range msg.Answer {
			if dk, ok := rr.(*dns.DNSKEY); ok {
				res.Signed = true
				algSet[dnssecAlgoName(dk.Algorithm)] = struct{}{}
			}
		}
		if res.Signed {
			res.ValidatedAD = msg.AuthenticatedData
			res.Algorithms = sortedKeys(algSet)
		} else {
			// Discover parent zone apex from Authority SOA so subdomains like www.cloudflare.com report accurately.
			for _, rr := range msg.Ns {
				if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Name != "" && !strings.EqualFold(soa.Hdr.Name, fqdn) {
					zoneApex = dns.Fqdn(soa.Hdr.Name)
					break
				}
			}
			if !strings.EqualFold(zoneApex, fqdn) {
				if apexMsg := lookup(zoneApex, dns.TypeDNSKEY); apexMsg != nil {
					for _, rr := range apexMsg.Answer {
						if dk, ok := rr.(*dns.DNSKEY); ok {
							res.Signed = true
							algSet[dnssecAlgoName(dk.Algorithm)] = struct{}{}
						}
					}
					if res.Signed {
						res.ValidatedAD = apexMsg.AuthenticatedData
						res.Algorithms = sortedKeys(algSet)
					}
				}
			}
		}
	}

	// 2. Query DS record at the zone apex (confirms parent delegation signer).
	if msg := lookup(zoneApex, dns.TypeDS); msg != nil {
		dsSet := make(map[string]struct{})
		for _, rr := range msg.Answer {
			if ds, ok := rr.(*dns.DS); ok {
				res.Signed = true
				dsSet[dnssecAlgoName(ds.Algorithm)] = struct{}{}
			}
		}
		if len(dsSet) > 0 {
			res.DSAlgorithms = sortedKeys(dsSet)
			if msg.AuthenticatedData {
				res.ValidatedAD = true
			}
		}
	}

	// 3. Query HTTPS SVCB (Type 65) to discover advertised HTTP/3 (alpn=h3) without waiting on HTTP HEAD.
	if msg, err := dnsExchangeDO(ctx, client, fqdn, dns.TypeHTTPS); err == nil && msg != nil {
		for _, rr := range msg.Answer {
			if h, ok := rr.(*dns.HTTPS); ok {
				for _, kv := range h.Value {
					if alpn, ok := kv.(*dns.SVCBAlpn); ok {
						for _, proto := range alpn.Alpn {
							if proto == "h3" || strings.HasPrefix(proto, "h3-") {
								res.HTTPSRecordH3 = true
							}
						}
					}
				}
			}
		}
	}

	// 4. Query DANE TLSA on _<port>._tcp.<host> (warns before CA rotation!).
	tlsaName := fmt.Sprintf("_%d._tcp.%s", port, host)
	if recs := lookupTLSARecords(ctx, tlsaName); len(recs) > 0 {
		res.HasTLSAPins = true
	}

	return res
}

func lookupTLSARecords(ctx context.Context, name string) []string {
	client := &dns.Client{
		Net:     "udp",
		Timeout: 2 * time.Second,
	}
	msg, err := dnsExchangeDO(ctx, client, dns.Fqdn(name), dns.TypeTLSA)
	if err != nil || msg == nil {
		return nil
	}
	var out []string
	for _, rr := range msg.Answer {
		if t, ok := rr.(*dns.TLSA); ok {
			out = append(out, fmt.Sprintf("%s usage=%d selector=%d matching=%d", name, t.Usage, t.Selector, t.MatchingType))
		}
	}
	sort.Strings(out)
	return out
}

func dnsExchangeDO(ctx context.Context, client *dns.Client, fqdn string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(fqdn, qtype)
	m.SetEdns0(4096, true) // DO=1 (DNSSEC OK)
	m.RecursionDesired = true

	r, _, err := client.ExchangeContext(ctx, m, defaultDNSResolver)
	if err != nil {
		return nil, err
	}
	if r != nil && r.Truncated {
		tcpClient := &dns.Client{Net: "tcp", Timeout: 2500 * time.Millisecond}
		r, _, err = tcpClient.ExchangeContext(ctx, m, defaultDNSResolver)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

func dnssecAlgoName(alg uint8) string {
	if name, ok := dns.AlgorithmToString[alg]; ok {
		return fmt.Sprintf("%s (%d)", name, alg)
	}
	return fmt.Sprintf("ALG-%d", alg)
}
