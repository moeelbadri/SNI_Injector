package process

import (
	"errors"
	"net/netip"

	"github.com/sagernet/sing/common/winiphlpapi"
)

// Unknown/ambiguous owners must not silently become the first row's PID.
// Windows socket tables are snapshots, not an atomic process identity service.
func cloakLinkOwner(network string, source, _ netip.AddrPort) (uint32, error) {
	owners := make(map[uint32]bool)
	add := func(local netip.AddrPort, pid uint32, wildcard bool) {
		if local == source || wildcard && local.Addr().IsUnspecified() && local.Port() == source.Port() {
			owners[pid] = true
		}
	}
	switch {
	case network == "tcp" && source.Addr().Is4():
		rows, err := winiphlpapi.GetExtendedTcpTable()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			add(netip.AddrPortFrom(winiphlpapi.DwordToAddr(row.DwLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort)), row.DwOwningPid, false)
		}
	case network == "tcp" && source.Addr().Is6():
		rows, err := winiphlpapi.GetExtendedTcp6Table()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			add(netip.AddrPortFrom(netip.AddrFrom16(row.UcLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort)), row.DwOwningPid, false)
		}
	case network == "udp" && source.Addr().Is4():
		rows, err := winiphlpapi.GetExtendedUdpTable()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			add(netip.AddrPortFrom(winiphlpapi.DwordToAddr(row.DwLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort)), row.DwOwningPid, true)
		}
	case network == "udp" && source.Addr().Is6():
		rows, err := winiphlpapi.GetExtendedUdp6Table()
		if err != nil {
			return 0, err
		}
		for _, row := range rows {
			add(netip.AddrPortFrom(netip.AddrFrom16(row.UcLocalAddr), winiphlpapi.DwordToPort(row.DwLocalPort)), row.DwOwningPid, true)
		}
	default:
		return 0, errors.New("unsupported socket family/network")
	}
	if len(owners) != 1 {
		return 0, errors.New("socket owner unknown or ambiguous")
	}
	for pid := range owners {
		return pid, nil
	}
	panic("unreachable")
}
