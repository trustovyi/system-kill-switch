package main

import (
	"fmt"
	"net/netip"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The rules live in the Windows Filtering Platform in a dynamic session, as in WireGuard for Windows:
// they belong to the service process. When the process is gone for any reason (stopped, crashed, its file
// deleted by an antivirus), Windows itself removes every rule. Nothing of ours has to be left to do it.
// The layouts below are for 64-bit Windows, the only kind the program is built for.

type fwpBlob struct {
	size uint32
	data *byte
}

type fwpValue struct {
	kind  uint32
	value uintptr
}

type fwpDisplay struct{ name, description *uint16 }

type fwpSession struct {
	key        windows.GUID
	display    fwpDisplay
	flags      uint32
	waitMillis uint32
	process    uint32
	sid        *windows.SID
	user       *uint16
	kernelMode int32
	_          int32
}

type fwpSublayer struct {
	key      windows.GUID
	display  fwpDisplay
	flags    uint32
	provider *windows.GUID
	data     fwpBlob
	weight   uint16
}

type fwpCondition struct {
	field windows.GUID
	match uint32
	value fwpValue
}

type fwpFilter struct {
	key        windows.GUID
	display    fwpDisplay
	flags      uint32
	provider   *windows.GUID
	data       fwpBlob
	layer      windows.GUID
	sublayer   windows.GUID
	weight     fwpValue
	count      uint32
	conditions *fwpCondition
	action     uint32
	callout    windows.GUID
	context    [2]uint64
	reserved   *windows.GUID
	id         uint64
	effective  fwpValue
}

type fwpV4 struct{ addr, mask uint32 }

type fwpV6 struct {
	addr [16]byte
	bits uint8
}

const (
	fwpDynamic   = 1
	fwpUint8     = 1
	fwpUint32    = 3
	fwpHard      = 8 // no other program can overrule this filter
	fwpUint64    = 4
	fwpV4Mask    = 0x100
	fwpV6Mask    = 0x101
	fwpBlock     = 0x1001
	fwpPermit    = 0x1002
	wfpChunk     = 1000
	weightBlock  = 1
	weightPermit = 10
)

var (
	layerConnect4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnect6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	fieldRemote   = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	fieldAdapter  = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	fieldType     = windows.GUID{Data1: 0xdaf8cd14, Data2: 0xe09e, Data3: 0x4c93, Data4: [8]byte{0xa5, 0xae, 0xc5, 0xc1, 0x3b, 0x73, 0xff, 0xca}}

	fwpuclnt       = windows.NewLazySystemDLL("fwpuclnt.dll")
	procOpen       = fwpuclnt.NewProc("FwpmEngineOpen0")
	procClose      = fwpuclnt.NewProc("FwpmEngineClose0")
	procBegin      = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procCommit     = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procAbort      = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procSublayer   = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFilterAdd  = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDel  = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFilterGet  = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFreeMemory = fwpuclnt.NewProc("FwpmFreeMemory0")
)

func fwpCall(what string, p *windows.LazyProc, args ...uintptr) error {
	if r, _, _ := p.Call(args...); r != 0 {
		return fmt.Errorf("фильтр Windows: %s: 0x%08x", what, uint32(r))
	}
	return nil
}

type wfpFilter struct {
	key   windows.GUID
	count uint32
}

// wfp is one open session with the rules that are in it.
type wfp struct {
	handle  windows.Handle
	layer   windows.GUID // of this session alone: during an update two of them overlap
	filters []wfpFilter
}

func openWFP() (*wfp, error) {
	name, _ := windows.UTF16PtrFromString("System Kill Switch")
	s := &fwpSession{display: fwpDisplay{name: name}, flags: fwpDynamic, waitMillis: 15000}
	w := &wfp{}
	const winNT = 10
	err := fwpCall("сеанс", procOpen, 0, winNT, 0, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&w.handle)))
	if err != nil {
		return nil, err
	}
	runtime.KeepAlive(s)
	if w.layer, err = windows.GenerateGUID(); err != nil {
		w.close()
		return nil, err
	}
	l := &fwpSublayer{key: w.layer, display: fwpDisplay{name: name}, weight: 0xffff}
	if err := fwpCall("слой", procSublayer, uintptr(w.handle), uintptr(unsafe.Pointer(l)), 0); err != nil {
		w.close()
		return nil, err
	}
	runtime.KeepAlive(l)
	return w, nil
}

// close removes every rule at once.
func (w *wfp) close() {
	if w.handle != 0 {
		_, _, _ = procClose.Call(uintptr(w.handle))
		w.handle, w.filters = 0, nil
	}
}

func (w *wfp) add(layer windows.GUID, action uint32, weight uint8, conds []fwpCondition) error {
	key, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString("System Kill Switch")
	f := &fwpFilter{key: key, display: fwpDisplay{name: name}, layer: layer, sublayer: w.layer,
		weight: fwpValue{fwpUint8, uintptr(weight)}, count: uint32(len(conds)), conditions: &conds[0], action: action}
	if action == fwpBlock {
		f.flags = fwpHard
	}
	var id uint64
	err = fwpCall("правило", procFilterAdd, uintptr(w.handle), uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(f)
	runtime.KeepAlive(conds)
	if err == nil {
		w.filters = append(w.filters, wfpFilter{key, f.count})
	}
	return err
}

// apply replaces all rules in one transaction: there is no moment with half of them.
// Everything on adapters of the given types is closed except the permitted networks; the listed adapters (old VPN
// drivers that call themselves Ethernet) are open. Conditions on one field are alternatives.
func (w *wfp) apply(allowed []netip.Prefix, types []uint32, open []uint64) (err error) {
	if err = fwpCall("начало", procBegin, uintptr(w.handle), 0); err != nil {
		return err
	}
	old := w.filters
	w.filters = nil
	defer func() {
		if err != nil {
			_, _, _ = procAbort.Call(uintptr(w.handle))
			w.filters = old
		}
	}()
	for _, f := range old {
		k := f.key
		if err = fwpCall("удаление", procFilterDel, uintptr(w.handle), uintptr(unsafe.Pointer(&k))); err != nil {
			return err
		}
	}
	for _, fam := range []struct {
		layer windows.GUID
		v4    bool
	}{{layerConnect4, true}, {layerConnect6, false}} {
		block := make([]fwpCondition, len(types))
		for i, t := range types {
			block[i] = fwpCondition{fieldType, 0, fwpValue{fwpUint32, uintptr(t)}}
		}
		if err = w.add(fam.layer, fwpBlock, weightBlock, block); err != nil {
			return err
		}
		if len(open) > 0 {
			ids := append([]uint64(nil), open...)
			var pin runtime.Pinner
			pin.Pin(&ids[0])
			conds := make([]fwpCondition, len(ids))
			for i := range ids {
				conds[i] = fwpCondition{fieldAdapter, 0, fwpValue{fwpUint64, uintptr(unsafe.Pointer(&ids[i]))}}
			}
			err = w.add(fam.layer, fwpPermit, weightPermit, conds)
			pin.Unpin()
			if err != nil {
				return err
			}
		}
		nets := filter(allowed, fam.v4)
		for len(nets) > 0 {
			n := min(len(nets), wfpChunk)
			if err = w.permit(fam.layer, nets[:n], fam.v4); err != nil {
				return err
			}
			nets = nets[n:]
		}
	}
	return fwpCall("запись", procCommit, uintptr(w.handle))
}

func (w *wfp) permit(layer windows.GUID, nets []netip.Prefix, v4 bool) error {
	conds := make([]fwpCondition, len(nets))
	a4, a6 := make([]fwpV4, len(nets)), make([]fwpV6, len(nets))
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&a4[0])
	pin.Pin(&a6[0])
	for i, p := range nets {
		p = p.Masked()
		c := fwpCondition{field: fieldRemote}
		if v4 {
			a4[i] = v4Mask(p)
			c.value = fwpValue{fwpV4Mask, uintptr(unsafe.Pointer(&a4[i]))}
		} else {
			a6[i] = fwpV6{p.Addr().As16(), uint8(p.Bits())}
			c.value = fwpValue{fwpV6Mask, uintptr(unsafe.Pointer(&a6[i]))}
		}
		conds[i] = c
	}
	return w.add(layer, fwpPermit, weightPermit, conds)
}

func v4Mask(p netip.Prefix) fwpV4 {
	b := p.Addr().As4()
	return fwpV4{uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), uint32(uint64(0xffffffff) << (32 - p.Bits()))}
}

// inPlace asks Windows for every rule: all of them are there and none lost its conditions.
func (w *wfp) inPlace() bool {
	if w == nil || w.handle == 0 || len(w.filters) == 0 {
		return false
	}
	for _, f := range w.filters {
		k := f.key
		var got *fwpFilter
		if r, _, _ := procFilterGet.Call(uintptr(w.handle), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&got))); r != 0 || got == nil {
			return false
		}
		same := got.count == f.count
		_, _, _ = procFreeMemory.Call(uintptr(unsafe.Pointer(&got)))
		if !same {
			return false
		}
	}
	return true
}
