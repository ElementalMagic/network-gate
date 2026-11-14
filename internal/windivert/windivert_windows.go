package windivert

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"netgate/internal/procinfo"
)

var ownerPIDFunc = procinfo.OwnerPID

// shutdownGrace bounds how long Run waits for the receive loop to drain
// after WinDivertShutdown before cancelling its pending read.
const shutdownGrace = 5 * time.Second

const installHint = "WinDivert.dll and WinDivert64.sys (WinDivert 2.2, x64) must be next to netgate.exe; " +
	"scripts/fetch-windivert.sh downloads them"

// DLL is a loaded WinDivert.dll (pure Go binding, no cgo).
type DLL struct {
	path                                        string
	open, recv, send, shutdown, close, getParam *windows.LazyProc
}

// LoadDLL loads WinDivert.dll from path, which should be absolute so that
// LoadLibrary does not search other directories. The driver
// (WinDivert64.sys) is installed from the DLL's directory on first Open.
func LoadDLL(path string) (*DLL, error) {
	ld := windows.NewLazyDLL(path)
	if err := ld.Load(); err != nil {
		return nil, fmt.Errorf("windivert: cannot load %s: %w (%s)", path, err, installHint)
	}
	d := &DLL{
		path:     path,
		open:     ld.NewProc("WinDivertOpen"),
		recv:     ld.NewProc("WinDivertRecv"),
		send:     ld.NewProc("WinDivertSend"),
		shutdown: ld.NewProc("WinDivertShutdown"),
		close:    ld.NewProc("WinDivertClose"),
		getParam: ld.NewProc("WinDivertGetParam"),
	}
	for _, p := range []*windows.LazyProc{d.open, d.recv, d.send, d.shutdown, d.close, d.getParam} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("windivert: %s is not WinDivert 2.x: %w", path, err)
		}
	}
	return d, nil
}

// Handle is an open WinDivert handle. Recv, Send and Shutdown may be used
// from several goroutines at once.
type Handle struct {
	dll    *DLL
	h      windows.Handle
	mu     sync.RWMutex // Close waits for in-flight Send/Shutdown calls
	closed atomic.Bool
}

// Open calls WinDivertOpen(filter, layer, priority, flags).
func (d *DLL) Open(filter string, layer Layer, priority int16, flags uint64) (*Handle, error) {
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, fmt.Errorf("windivert: filter: %w", err)
	}
	// LazyProc.Call is //go:uintptrescapes: pointer arguments stay alive
	// and in place for the duration of the call.
	r, _, e := d.open.Call(uintptr(unsafe.Pointer(f)), uintptr(layer), uintptr(priority), uintptr(flags))
	if windows.Handle(r) == windows.InvalidHandle {
		return nil, openError(e, filepath.Dir(d.path))
	}
	return &Handle{dll: d, h: windows.Handle(r)}, nil
}

// Recv blocks until a packet is diverted, copies it into buf and its
// metadata into addr, and returns its length. It returns ErrShutdown once
// the handle has been shut down and its queue is empty.
func (h *Handle) Recv(buf []byte, addr *Address) (int, error) {
	if h.closed.Load() {
		return 0, ErrShutdown
	}
	if len(buf) == 0 {
		return 0, errors.New("windivert: empty receive buffer")
	}
	var n uint32
	r, _, err := h.dll.recv.Call(uintptr(h.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(addr)))
	if uint32(r) == 0 { // BOOL: only the low 32 bits are defined
		switch {
		case errors.Is(err, windows.ERROR_NO_DATA):
			return 0, ErrShutdown
		case errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER):
			return int(n), ErrTruncated
		}
		return 0, fmt.Errorf("windivert: WinDivertRecv: %w", err)
	}
	return int(n), nil
}

// Send injects pkt in the direction (and, inbound, on the interface) given
// by addr. Unmodified packets may be re-injected with their captured address.
func (h *Handle) Send(pkt []byte, addr *Address) error {
	if len(pkt) == 0 {
		return errors.New("windivert: empty packet")
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed.Load() {
		return ErrShutdown
	}
	r, _, err := h.dll.send.Call(uintptr(h.h), uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)),
		0, uintptr(unsafe.Pointer(addr)))
	if uint32(r) == 0 { // BOOL: only the low 32 bits are defined
		return fmt.Errorf("windivert: WinDivertSend: %w", err)
	}
	return nil
}

// Shutdown calls WinDivertShutdown. After ShutdownRecv, Recv returns the
// packets already queued and then ErrShutdown.
func (h *Handle) Shutdown(how Shutdown) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed.Load() {
		return ErrShutdown
	}
	if r, _, err := h.dll.shutdown.Call(uintptr(h.h), uintptr(how)); uint32(r) == 0 {
		return fmt.Errorf("windivert: WinDivertShutdown: %w", err)
	}
	return nil
}

// Param calls WinDivertGetParam.
func (h *Handle) Param(p Param) (uint64, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed.Load() {
		return 0, ErrShutdown
	}
	var v uint64
	if r, _, err := h.dll.getParam.Call(uintptr(h.h), uintptr(p), uintptr(unsafe.Pointer(&v))); uint32(r) == 0 {
		return 0, fmt.Errorf("windivert: WinDivertGetParam: %w", err)
	}
	return v, nil
}

// cancelIO aborts I/O pending on the handle in any goroutine (CancelIoEx):
// a blocked Recv fails with ERROR_OPERATION_ABORTED.
func (h *Handle) cancelIO() error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed.Load() {
		return ErrShutdown
	}
	return windows.CancelIoEx(h.h, nil)
}

// Close calls WinDivertClose; packets still queued are dropped by the
// driver. It is idempotent.
func (h *Handle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed.Swap(true) {
		return nil
	}
	if r, _, err := h.dll.close.Call(uintptr(h.h)); uint32(r) == 0 {
		return fmt.Errorf("windivert: WinDivertClose: %w", err)
	}
	return nil
}

func openError(err error, dir string) error {
	var hint string
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		hint = "run netgate as Administrator"
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		hint = "WinDivert64.sys not found in " + dir + "; " + installHint
	case errors.Is(err, windows.ERROR_INVALID_IMAGE_HASH):
		hint = "driver signature rejected; use the signed x64 WinDivert64.sys from the official 2.2.2 release"
	case errors.Is(err, windows.ERROR_DRIVER_FAILED_PRIOR_UNLOAD):
		hint = "another program loaded a different WinDivert driver version; stop it or reboot"
	case errors.Is(err, windows.ERROR_DRIVER_BLOCKED):
		hint = "driver blocked by security software, Memory integrity (HVCI), or a VM without driver support"
	case errors.Is(err, windows.EPT_S_NOT_REGISTERED):
		hint = "the Base Filtering Engine (BFE) service is not running"
	case errors.Is(err, windows.ERROR_INVALID_PARAMETER):
		hint = "invalid filter, layer, priority or flags"
	default:
		hint = "run as Administrator; " + installHint
	}
	return fmt.Errorf("windivert: WinDivertOpen: %w (%s)", err, hint)
}

// Run diverts traffic until ctx is cancelled, then shuts the handle down,
// lets the queued packets through, waits for the decision workers and
// closes the handle; the driver stops filtering when the handle closes.
func (b *Backend) Run(ctx context.Context) error {
	if b.decide == nil {
		return b.fail(errors.New("windivert: Options.Engine is nil"))
	}
	if runtime.GOARCH != "amd64" {
		return b.fail(fmt.Errorf("windivert: only x64 Windows is supported, not %s", runtime.GOARCH))
	}
	path, err := b.libraryPath()
	if err != nil {
		return b.fail(err)
	}
	dll, err := LoadDLL(path)
	if err != nil {
		return b.fail(err)
	}
	h, err := dll.Open(Filter, LayerNetwork, 0, 0)
	if err != nil {
		return b.fail(err)
	}
	defer h.Close()

	driver := "unknown"
	if major, err := h.Param(ParamVersionMajor); err == nil {
		if minor, err := h.Param(ParamVersionMinor); err == nil {
			driver = fmt.Sprintf("%d.%d", major, minor)
		}
	}
	b.mu.Lock()
	b.err, b.driver = "", driver
	b.mu.Unlock()
	// Names cached before now would never be seen by the DNS sniffer.
	if err := flushDNSCache(); err != nil {
		b.log.Debug("windivert: DnsFlushResolverCache failed", "err", err)
	}
	b.active.Store(true)
	defer b.active.Store(false)
	b.log.Info("windivert: intercepting outgoing TCP/UDP of all programs", "driver", driver, "dll", path)

	var watchers sync.WaitGroup
	defer watchers.Wait()
	pctx, stopWatchers := context.WithCancel(ctx)
	defer stopWatchers() // runs before watchers.Wait
	watchers.Go(func() { b.watchLocalProxies(pctx, dll) })

	done := make(chan error, 1)
	go func() { done <- b.serve(ctx, h) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		if serr := h.Shutdown(ShutdownRecv); serr != nil {
			b.log.Warn("windivert: shutdown failed", "err", serr)
		}
		select {
		case err = <-done:
		case <-time.After(shutdownGrace):
			// Never close the handle under a blocked WinDivertRecv: the
			// handle value could be reused while the call is in flight.
			b.log.Warn("windivert: receive loop still blocked after WinDivertShutdown; cancelling its read")
			if cerr := h.cancelIO(); cerr != nil {
				b.log.Warn("windivert: CancelIoEx failed", "err", cerr)
			}
			err = <-done
		}
	}
	if err != nil && ctx.Err() == nil {
		return b.fail(err)
	}
	return nil
}

// proxyWatchInterval: how often the system proxy settings are re-read.
const proxyWatchInterval = 3 * time.Second

// watchLocalProxies keeps a second handle open for connections to the local
// proxies in the system proxy settings, reopening it whenever they change,
// until ctx is done.
func (b *Backend) watchLocalProxies(ctx context.Context, dll *DLL) {
	if b.localProxies == nil {
		return
	}
	var cur []uint16
	var lastErr string
	stop := func() {}
	defer func() { stop() }()
	t := time.NewTicker(proxyWatchInterval)
	defer t.Stop()
	for {
		list := b.localProxies()
		addrs := make([]netip.AddrPort, len(list))
		names := make([]string, len(list))
		for i, p := range list {
			addrs[i], names[i] = p.Addr, p.String()
		}
		if ports := proxyPorts(addrs, nil); !slices.Equal(ports, cur) {
			stop()
			stop, cur = func() {}, ports
			if len(ports) == 0 {
				b.setProxies(nil, "")
				b.log.Info("windivert: no local proxy in the system proxy settings any more")
			} else if s, err := b.startProxySession(ctx, dll, ports); err != nil {
				if err.Error() != lastErr { // retried every tick; logged once
					b.log.Error("windivert: cannot inspect connections to local proxies", "proxies", strings.Join(names, ", "), "err", err)
				}
				lastErr = err.Error()
				b.setProxies(names, lastErr)
				cur = nil // try again on the next tick
			} else {
				stop, lastErr = s, ""
				b.setProxies(names, "")
				b.log.Info("windivert: checking connections programs make through local proxies (system proxy of a VPN app)",
					"proxies", strings.Join(names, ", "))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// startProxySession opens a handle for the ports and serves it; the returned
// function shuts it down, lets everything held through and closes it.
func (b *Backend) startProxySession(ctx context.Context, dll *DLL, ports []uint16) (func(), error) {
	h, err := dll.Open(proxyFilter(ports), LayerNetwork, 0, 0)
	if err != nil {
		return nil, err
	}
	s := newProxySession(h, ports, b.proxyTable)
	done := make(chan error, 1)
	go func() { done <- b.serveProxy(ctx, s) }()
	return func() {
		if err := h.Shutdown(ShutdownRecv); err != nil {
			b.log.Warn("windivert: local proxy handle shutdown failed", "err", err)
		}
		var err error
		select {
		case err = <-done:
		case <-time.After(shutdownGrace):
			b.log.Warn("windivert: local proxy receive loop still blocked after WinDivertShutdown; cancelling its read")
			if cerr := h.cancelIO(); cerr != nil {
				b.log.Warn("windivert: CancelIoEx failed", "err", cerr)
			}
			err = <-done
		}
		if err != nil && ctx.Err() == nil {
			b.log.Warn("windivert: local proxy handle stopped", "ports", fmtPorts(ports), "err", err)
		}
		h.Close()
	}, nil
}

func (b *Backend) setProxies(names []string, err string) {
	b.mu.Lock()
	b.proxies, b.proxyErr = names, err
	b.mu.Unlock()
}

func (b *Backend) libraryPath() (string, error) {
	p := b.dllPath
	if p == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("windivert: locate executable: %w", err)
		}
		p = filepath.Join(filepath.Dir(exe), "WinDivert.dll")
	}
	return filepath.Abs(p)
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// flushDNSCache empties the Windows DNS client cache (undocumented but
// stable dnsapi.dll export, what `ipconfig /flushdns` calls).
func flushDNSCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	if r, _, err := procDnsFlushResolverCache.Call(); uint32(r) == 0 {
		return err
	}
	return nil
}
