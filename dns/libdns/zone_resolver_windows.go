//go:build windows

package libdns

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Obtain the system-configured DNS endpoints from active adapters; never
// substitute a public resolver when the platform has none configured.
func systemZoneResolvers() []string {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME
	size := uint32(15 << 10)
	for attempt := 0; attempt < 3 && size > 0 && size <= 1<<20; attempt++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		var servers []string
		for adapter := first; adapter != nil; adapter = adapter.Next {
			if adapter.OperStatus != windows.IfOperStatusUp {
				continue
			}
			for server := adapter.FirstDnsServerAddress; server != nil; server = server.Next {
				if server.Address.Sockaddr != nil {
					if ip := server.Address.IP(); ip != nil {
						servers = append(servers, ip.String())
					}
				}
			}
		}
		return trustedResolverEndpoints(servers)
	}
	return nil
}
