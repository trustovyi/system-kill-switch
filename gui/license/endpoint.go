package license

import (
	_ "embed"
	"log"
	"net/netip"
	"strings"
)

// Cloudflare ips-v4 and ips-v6, Fastly public-ip-list, and AWS CloudFront edge ranges.
//
//go:embed shared-cdn.txt
var sharedCDNList string

var sharedCDN = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, raw := range strings.Fields(sharedCDNList) {
		prefixes = append(prefixes, netip.MustParsePrefix(raw))
	}
	return prefixes
}()

func sharedAddress(ip netip.Addr) bool {
	for _, prefix := range sharedCDN {
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (c Client) allowEndpoint(ip netip.Addr) bool {
	if sharedAddress(ip) {
		log.Print("system-kill-switch: пропущен IP API из диапазона общего CDN")
		return false
	}
	if !c.dedicated[ip] {
		log.Print("system-kill-switch: пропущен IP API вне списка выделенных адресов")
		return false
	}
	return true
}

func (c Client) allowedCachedEndpoints(addresses []string) []string {
	var allowed []string
	for _, raw := range addresses {
		if ip, err := netip.ParseAddr(raw); err == nil && c.dedicated[ip.Unmap()] && !sharedAddress(ip) {
			allowed = append(allowed, raw)
		}
	}
	return allowed
}

// FilterServerAllow preserves the server's ordinary entries and rejects known shared CDN addresses.
func FilterServerAllow(addresses []string) []string {
	var allowed []string
next:
	for _, raw := range addresses {
		if ip, err := netip.ParseAddr(raw); err == nil && sharedAddress(ip) {
			log.Print("system-kill-switch: пропущен адрес из диапазона общего CDN")
			continue
		}
		if candidate, err := netip.ParsePrefix(raw); err == nil {
			for _, prefix := range sharedCDN {
				if candidate.Overlaps(prefix) {
					log.Print("system-kill-switch: пропущена подсеть, пересекающая общий CDN")
					continue next
				}
			}
		}
		allowed = append(allowed, raw)
	}
	return allowed
}
