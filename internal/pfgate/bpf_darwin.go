//go:build darwin

package pfgate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	dnsBufLen    = 1 << 17
	pflogBufLen  = 1 << 18
	dnsTimeout   = 500 * time.Millisecond // read timeout: how fast sniffers notice they must stop
	pflogTimeout = time.Second            // also the merged-event flush cadence
	pflogIface   = "pflog0"
	retryOpen    = time.Minute // after a sniffer failed to open
)

// bpfDev is an open /dev/bpfN attached to an interface.
//
// It is a raw blocking descriptor with a read timeout rather than an
// os.File: the Go poller cannot register a BPF device on darwin (it adds an
// EVFILT_WRITE filter, which bpf rejects), and closing a blocking os.File does
// not interrupt a pending read. With BIOCSRTIMEOUT a read returns at least
// every timeout, empty if nothing arrived, so readers can check for stop.
type bpfDev struct {
	fd   int
	dlt  uint32
	blen int // reads must use exactly this buffer size
}

// openBPF attaches a BPF device to iface in immediate mode with the kernel
// filter that filter returns for the interface's data link type (nil = none).
func openBPF(iface string, bufLen int, timeout time.Duration, filter func(dlt uint32) ([]bpf.Instruction, error)) (*bpfDev, error) {
	fd, err := openBPFDevice()
	if err != nil {
		return nil, err
	}
	d := &bpfDev{fd: fd}
	if err := d.setup(iface, bufLen, timeout, filter); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bpf on %s: %w", iface, err)
	}
	return d, nil
}

// openBPFDevice opens the first free /dev/bpfN. darwin creates the next
// device node when the last one is opened.
func openBPFDevice() (int, error) {
	for i := 0; i < 256; i++ {
		fd, err := unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, unix.EBUSY):
			continue
		case errors.Is(err, unix.ENOENT):
			return -1, errors.New("bpf: all /dev/bpf devices are busy")
		default:
			return -1, fmt.Errorf("bpf: open /dev/bpf%d: %w", i, err)
		}
	}
	return -1, errors.New("bpf: all /dev/bpf devices are busy")
}

func (d *bpfDev) setup(iface string, bufLen int, timeout time.Duration, filter func(uint32) ([]bpf.Instruction, error)) error {
	// The buffer size must be set before attaching to an interface.
	if err := unix.IoctlSetPointerInt(d.fd, unix.BIOCSBLEN, bufLen); err != nil {
		return fmt.Errorf("BIOCSBLEN: %w", err)
	}
	var ifr [32]byte // struct ifreq; only ifr_name is used
	copy(ifr[:unix.IFNAMSIZ-1], iface)
	if err := ioctlPtr(d.fd, unix.BIOCSETIF, unsafe.Pointer(&ifr)); err != nil {
		return fmt.Errorf("BIOCSETIF: %w", err)
	}
	if err := unix.IoctlSetPointerInt(d.fd, unix.BIOCIMMEDIATE, 1); err != nil {
		return fmt.Errorf("BIOCIMMEDIATE: %w", err)
	}
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	if err := ioctlPtr(d.fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		return fmt.Errorf("BIOCSRTIMEOUT: %w", err)
	}
	dlt, err := unix.IoctlGetInt(d.fd, unix.BIOCGDLT)
	if err != nil {
		return fmt.Errorf("BIOCGDLT: %w", err)
	}
	d.dlt = uint32(dlt)
	if filter != nil {
		prog, err := filter(d.dlt)
		if err != nil {
			return err
		}
		raw, err := bpf.Assemble(prog)
		if err != nil {
			return err
		}
		insns := make([]unix.BpfInsn, len(raw))
		for i, r := range raw {
			insns[i] = unix.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
		}
		p := unix.BpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
		err = ioctlPtr(d.fd, unix.BIOCSETF, unsafe.Pointer(&p)) // also flushes the buffer
		runtime.KeepAlive(insns)
		if err != nil {
			return fmt.Errorf("BIOCSETF: %w", err)
		}
	}
	n, err := unix.IoctlGetInt(d.fd, unix.BIOCGBLEN)
	if err != nil {
		return fmt.Errorf("BIOCGBLEN: %w", err)
	}
	d.blen = n
	return nil
}

func ioctlPtr(fd int, req uint, arg unsafe.Pointer) error {
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	runtime.KeepAlive(arg)
	if e != 0 {
		return e
	}
	return nil
}

// read returns captured records, or n == 0 when the read timeout expired.
// It fails with ENXIO once the interface is gone.
func (d *bpfDev) read(buf []byte) (int, error) {
	for {
		n, err := unix.Read(d.fd, buf)
		if err != unix.EINTR {
			return n, err
		}
	}
}

func (d *bpfDev) close() { unix.Close(d.fd) }

// sniffDNS keeps a DNS-response sniffer on every up interface (VPN tunnels
// and lo0 included) until ctx is done, feeding answers to the DNS map.
func (s *session) sniffDNS(ctx context.Context) {
	type sniffer struct {
		stop atomic.Bool
		done chan struct{}
	}
	open := map[string]*sniffer{}
	retry := map[string]time.Time{}
	var wg sync.WaitGroup
	defer func() {
		wg.Wait() // readers see ctx within one read timeout
		s.b.setSniffing(nil)
	}()

	scan := func() {
		ifs, err := net.Interfaces()
		if err != nil {
			s.log.Warn("pf: cannot list interfaces for DNS sniffing", "err", err)
			return
		}
		now := time.Now()
		up := map[string]bool{}
		for _, ifi := range ifs {
			if ifi.Flags&net.FlagUp != 0 && sniffable(ifi.Name) {
				up[ifi.Name] = true
			}
		}
		for name, sn := range open {
			select {
			case <-sn.done: // the interface was detached: reopen at once if it is back
				delete(open, name)
				continue
			default:
			}
			if !up[name] {
				sn.stop.Store(true)
				delete(open, name)
			}
		}
		for name := range up {
			if open[name] != nil || now.Before(retry[name]) {
				continue
			}
			dev, err := openBPF(name, dnsBufLen, dnsTimeout, dnsFilter)
			if err != nil {
				s.log.Debug("pf: no DNS sniffing on interface", "iface", name, "err", err)
				retry[name] = now.Add(retryOpen)
				continue
			}
			sn := &sniffer{done: make(chan struct{})}
			open[name] = sn
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer close(sn.done)
				defer dev.close()
				s.readDNS(ctx, name, dev, &sn.stop)
			}()
		}
		names := make([]string, 0, len(open))
		for name := range open {
			names = append(names, name)
		}
		slices.Sort(names)
		s.b.setSniffing(names)
	}

	scan()
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			scan()
		}
	}
}

// sniffable excludes interfaces that never carry unicast DNS: pflog, and
// Apple's AWDL/low-latency WLAN peer-to-peer links.
func sniffable(name string) bool {
	for _, p := range []string{"pflog", "awdl", "llw"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

func (s *session) readDNS(ctx context.Context, iface string, dev *bpfDev, stop *atomic.Bool) {
	dns := s.eng.DNS()
	buf := make([]byte, dev.blen)
	for ctx.Err() == nil && !stop.Load() {
		n, err := dev.read(buf)
		if err != nil {
			s.log.Debug("pf: DNS sniffer stopped", "iface", iface, "err", err)
			return
		}
		bpfRecords(buf[:n], func(pkt []byte, truncated bool) {
			if truncated {
				return
			}
			if ip, ok := linkPayload(dev.dlt, pkt); ok {
				for _, a := range dnsAnswers(ip) {
					dns.Add(a.Name, a.IPs, a.TTL)
				}
			}
		})
	}
}

// readPflog turns packets dropped by the anchor's rules into block events
// until ctx is done. macOS has no pflog0 until it is created; one created
// here is destroyed on return.
func (s *session) readPflog(ctx context.Context) {
	if _, err := net.InterfaceByName(pflogIface); err != nil {
		out, err := exec.CommandContext(ctx, "/sbin/ifconfig", pflogIface, "create").CombinedOutput()
		if err != nil {
			s.log.Warn("pf: pflog0 is unavailable, blocked packets will not be logged", "err", err, "output", strings.TrimSpace(string(out)))
			s.b.setPflog("unavailable: " + err.Error())
			return
		}
		defer func() {
			if out, err := exec.Command("/sbin/ifconfig", pflogIface, "destroy").CombinedOutput(); err != nil {
				s.log.Debug("pf: could not destroy pflog0", "err", err, "output", strings.TrimSpace(string(out)))
			}
		}()
	}
	dev, err := openBPF(pflogIface, pflogBufLen, pflogTimeout, nil)
	if err == nil && dev.dlt != dltPflog {
		dev.close()
		err = fmt.Errorf("unexpected data link type %d", dev.dlt)
	}
	if err != nil {
		s.log.Warn("pf: cannot read pflog0, blocked packets will not be logged", "err", err)
		s.b.setPflog("unavailable: " + err.Error())
		return
	}
	defer dev.close()
	s.b.setPflog(pflogIface)

	m := newMerger(mergeWindow)
	defer func() {
		for _, ev := range m.flush(time.Now(), true) {
			s.eng.Record(ev)
		}
	}()
	buf := make([]byte, dev.blen)
	for ctx.Err() == nil {
		n, err := dev.read(buf)
		if err != nil {
			s.log.Warn("pf: pflog reader stopped, blocked packets will not be logged", "err", err)
			s.b.setPflog("stopped: " + err.Error())
			return
		}
		now := time.Now()
		bpfRecords(buf[:n], func(rec []byte, _ bool) { s.handlePflog(rec, now, m) })
		for _, ev := range m.flush(now, false) {
			s.eng.Record(ev)
		}
	}
}
