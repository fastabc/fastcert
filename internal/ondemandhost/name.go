// Package ondemandhost defines the concrete DNS/IP identity shared by
// on-demand admission, issuance and deterministic certificate records.
package ondemandhost

import (
	"strings"

	"github.com/fastabc/fastkit/netx"
)

// Parse accepts an unbracketed name, not an HTTP authority. DNS case, one
// terminal DNS root dot and IPv4-mapped IPv6 addresses are canonicalized.
func Parse(raw string) (host string, isIP, ok bool) {
	if strings.HasPrefix(raw, "[") {
		return "", false, false
	}
	a, err := netx.ParseAuthority(raw, netx.AuthorityOptions{
		AllowBareIPv6: true, AllowTrailingDot: true, UnmapIPv4Mapped: true,
	})
	if err != nil || a.ExplicitPort {
		return "", false, false
	}
	return a.Host, a.IP.IsValid(), true
}
