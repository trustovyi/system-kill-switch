package main

import (
	"regexp"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	typeEthernet = 6
	typePPP      = 23
	typeLoopback = 24
	typeVirtual  = 53
	typeWiFi     = 71
	typeTunnel   = 131
)

// adapters: what the rules depend on.
type adapters struct {
	closed []uint32 // interface types to close
	open   []uint64 // VPN adapters that call themselves Ethernet
	vpn    string   // a VPN adapter with a route to the internet that the rules close
}

func (a adapters) same(b adapters) bool {
	return slices.Equal(a.closed, b.closed) && slices.Equal(a.open, b.open)
}

var (
	oldVPN     = regexp.MustCompile(`(?i)tap|vpn`)
	msAdapter  = regexp.MustCompile(`(?i)^(ms_|vms_)`)
	iphlpapi   = windows.NewLazySystemDLL("iphlpapi.dll")
	procRoutes = iphlpapi.NewProc("GetIpForwardTable2")
	procFree   = iphlpapi.NewProc("FreeMibTable")
)

// readAdapters. Ethernet and Wi-Fi are closed by type, so an adapter that is off now or appears later is closed too.
// Mobile modems have their own types. Wintun, WireGuard and Windows VPN connections have others and stay open.
// TAP drivers up to 9.23 call themselves Ethernet: they are recognised by the driver and opened by adapter.
func readAdapters() adapters {
	out := adapters{closed: []uint32{typeEthernet, typeWiFi, 243, 244}}
	const all, noAddresses = 0x100, 0x1 | 0x2 | 0x4 | 0x8
	size := uint32(64 << 10)
	var list *windows.IpAdapterAddresses
	var buf []byte
	for range 5 {
		buf = make([]byte, size)
		list = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, all|noAddresses, 0, list, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return out
		}
		list = nil
	}
	ids := componentIDs()
	routed := defaultRoutes()
	for a := list; a != nil; a = a.Next {
		row := windows.MibIfRow2{InterfaceLuid: a.Luid}
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row) != nil {
			continue
		}
		hardware := row.InterfaceAndOperStatusFlags&1 != 0
		if hardware && !slices.Contains([]uint32{typePPP, typeLoopback, typeVirtual, typeTunnel}, row.Type) && !slices.Contains(out.closed, row.Type) {
			out.closed = append(out.closed, row.Type)
		}
		if row.Type != typeEthernet || hardware {
			continue
		}
		id := ids[windows.BytePtrToString(a.AdapterName)]
		switch {
		case oldVPN.MatchString(id):
			out.open = append(out.open, a.Luid)
		case id != "" && !msAdapter.MatchString(id) && routed[a.Luid]:
			out.vpn = windows.UTF16PtrToString(a.FriendlyName)
		}
	}
	slices.Sort(out.closed)
	slices.Sort(out.open)
	return out
}

// componentIDs: adapter GUID to the name of its driver.
func componentIDs() map[string]string {
	out := map[string]string{}
	const class = `SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, class, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return out
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	for _, n := range names {
		a, err := registry.OpenKey(registry.LOCAL_MACHINE, class+`\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		guid, _, _ := a.GetStringValue("NetCfgInstanceId")
		id, _, _ := a.GetStringValue("ComponentId")
		a.Close()
		if guid != "" {
			out[guid] = id
		}
	}
	return out
}

// defaultRoutes: adapters with an IPv4 route to the whole internet or to its first half.
func defaultRoutes() map[uint64]bool {
	out := map[uint64]bool{}
	type row struct {
		luid   uint64
		index  uint32
		family uint16
		port   uint16
		addr   [4]byte
		_      [20]byte
		bits   uint8
		_      [3]byte
		_      [60]byte
	}
	const rowSize = 104
	var table unsafe.Pointer
	if r, _, _ := procRoutes.Call(windows.AF_INET, uintptr(unsafe.Pointer(&table))); r != 0 || table == nil {
		return out
	}
	defer procFree.Call(uintptr(table))
	n := *(*uint32)(table)
	for i := range uintptr(n) {
		r := (*row)(unsafe.Add(table, 8+i*rowSize))
		if r.addr == [4]byte{} && r.bits <= 1 {
			out[r.luid] = true
		}
	}
	return out
}
