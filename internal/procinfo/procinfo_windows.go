package procinfo

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tableMaxAge     = 200 * time.Millisecond // socket table snapshots
	snapshotMaxAge  = time.Second            // process list snapshots
	processCacheTTL = 5 * time.Second        // ByPID results
	maxAncestors    = 16
)

// OwnerOf returns the process owning the local TCP or UDP endpoint.
func OwnerOf(proto string, local netip.AddrPort) (*Process, error) {
	pid, err := OwnerPID(proto, local)
	if err != nil {
		return nil, err
	}
	return ByPID(pid)
}

// OwnerPID returns the PID owning the local TCP or UDP endpoint. It only
// reads the (briefly cached) socket tables, so it is cheap enough to call
// for every new flow.
func OwnerPID(proto string, local netip.AddrPort) (int, error) {
	start := time.Now()
	var tables []*socketTable
	switch v4 := local.Addr().Unmap().Is4(); {
	case proto == "tcp" && v4:
		tables = []*socketTable{&tcp4Table, &tcp6Table} // then dual-stack sockets
	case proto == "tcp":
		tables = []*socketTable{&tcp6Table}
	case proto == "udp" && v4:
		tables = []*socketTable{&udp4Table, &udp6Table}
	case proto == "udp":
		tables = []*socketTable{&udp6Table}
	default:
		return 0, fmt.Errorf("procinfo: unsupported protocol %q", proto)
	}
	for _, t := range tables {
		pid, ok, err := t.lookup(local, start)
		if err != nil {
			return 0, err
		}
		if ok {
			return int(pid), nil
		}
	}
	return 0, fmt.Errorf("procinfo: no %s socket bound to %s", proto, local)
}

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modiphlpapi.NewProc("GetExtendedUdpTable")

	tcp4Table = socketTable{kind: iphlpTCP4}
	tcp6Table = socketTable{kind: iphlpTCP6}
	udp4Table = socketTable{kind: iphlpUDP4}
	udp6Table = socketTable{kind: iphlpUDP6}
)

// socketTable caches one iphlpapi table. A miss refreshes it unless the
// snapshot was taken after the lookup started: a socket that connects now
// is not in an older snapshot.
type socketTable struct {
	kind  iphlpKind
	mu    sync.Mutex
	rows  []iphlpRow
	taken time.Time
}

func (t *socketTable) lookup(local netip.AddrPort, start time.Time) (uint32, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.taken) < tableMaxAge {
		if pid, ok := iphlpOwner(t.rows, local); ok {
			return pid, true, nil
		}
		if t.taken.After(start) {
			return 0, false, nil
		}
	}
	taken := time.Now() // before the fetch: the snapshot holds every socket older than this
	b, err := fetchTable(t.kind)
	if err != nil {
		return 0, false, err
	}
	rows, err := parseIphlpTable(b, t.kind)
	if err != nil {
		return 0, false, err
	}
	t.rows, t.taken = rows, taken
	pid, ok := iphlpOwner(rows, local)
	return pid, ok, nil
}

// fetchTable calls GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) or
// GetExtendedUdpTable(UDP_TABLE_OWNER_PID) for one address family.
func fetchTable(kind iphlpKind) ([]byte, error) {
	const (
		afInet, afInet6     = 2, 23
		tcpTableOwnerPIDAll = 5
		udpTableOwnerPID    = 1
	)
	proc, name, af, class := procGetExtendedTcpTable, "GetExtendedTcpTable", uintptr(afInet), uintptr(tcpTableOwnerPIDAll)
	switch kind {
	case iphlpTCP6:
		af = afInet6
	case iphlpUDP4:
		proc, name, class = procGetExtendedUdpTable, "GetExtendedUdpTable", udpTableOwnerPID
	case iphlpUDP6:
		proc, name, af, class = procGetExtendedUdpTable, "GetExtendedUdpTable", afInet6, udpTableOwnerPID
	}
	size := uint32(64 << 10)
	for range 8 { // the table can grow between the size query and the call
		buf := make([]byte, size)
		// The result is the error code itself (no GetLastError).
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		switch windows.Errno(uint32(r)) {
		case windows.ERROR_SUCCESS:
			return buf, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += size / 4
		default:
			return nil, fmt.Errorf("procinfo: %s: %w", name, windows.Errno(uint32(r)))
		}
	}
	return nil, errors.New("procinfo: socket table keeps growing")
}

// ByPID describes a process and its ancestors. The result is shared with
// other callers and must not be modified.
func ByPID(pid int) (*Process, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return nil, fmt.Errorf("procinfo: invalid pid %d", pid)
	}
	start := time.Now()
	id := uint32(pid)
	self := imageInfo(id)
	if p := cachedProcess(id, self.created); p != nil {
		return p, nil
	}
	procs, err := processList(id, start)
	if err != nil {
		return nil, err
	}
	entry, listed := procs[id]
	if !listed && self.path == "" {
		return nil, fmt.Errorf("procinfo: no process with pid %d", pid)
	}
	p := &Process{Ref: makeRef(id, self.path, entry.exe)}

	// Walk th32ParentProcessID. A parent PID can outlive its process and be
	// reused: a "parent" created after its child is unrelated.
	seen := map[uint32]bool{id: true}
	childCreated := self.created
	for cur := entry; listed && len(p.Ancestors) < maxAncestors; {
		ppid := cur.parent
		if ppid == 0 || ppid == 4 || seen[ppid] {
			break
		}
		parent, ok := procs[ppid]
		if !ok {
			break
		}
		info := imageInfo(ppid)
		if info.created != 0 && childCreated != 0 && info.created > childCreated {
			break
		}
		p.Ancestors = append(p.Ancestors, makeRef(ppid, info.path, parent.exe))
		seen[ppid] = true
		cur, childCreated = parent, info.created
	}
	p.Ancestors = slices.Clip(p.Ancestors) // appending to the shared result must copy
	storeProcess(id, self.created, p)
	return p, nil
}

func makeRef(pid uint32, path, exe string) Ref {
	name := exe // PROCESSENTRY32 szExeFile is already a base name
	if path != "" {
		name = filepath.Base(path)
	}
	return Ref{PID: int(pid), Name: name, Path: path}
}

type image struct {
	path    string // empty if the process cannot be opened (protected, exited)
	created uint64 // FILETIME; 0 if unknown
}

func imageInfo(pid uint32) image {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return image{}
	}
	defer windows.CloseHandle(h)
	var img image
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
		img.created = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	}
	for _, size := range []uint32{windows.MAX_PATH, 32 << 10} {
		buf := make([]uint16, size)
		n := size // in: buffer size in characters; out: length without the NUL
		err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		if err == nil {
			img.path = windows.UTF16ToString(buf[:n])
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			break
		}
	}
	return img
}

type procEntry struct {
	parent uint32
	exe    string
}

var procSnapshot struct {
	sync.Mutex
	procs map[uint32]procEntry // never modified once published
	taken time.Time
}

// processList returns a process snapshot containing pid if it still runs,
// refreshing the cached one when it is stale or misses pid.
func processList(pid uint32, start time.Time) (map[uint32]procEntry, error) {
	s := &procSnapshot
	s.Lock()
	defer s.Unlock()
	if s.procs != nil && time.Since(s.taken) < snapshotMaxAge {
		if _, ok := s.procs[pid]; ok || s.taken.After(start) {
			return s.procs, nil
		}
	}
	taken := time.Now() // before the snapshot, as in socketTable.lookup
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("procinfo: CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(h)
	procs := make(map[uint32]procEntry, 512)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		procs[e.ProcessID] = procEntry{parent: e.ParentProcessID, exe: windows.UTF16ToString(e.ExeFile[:])}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, fmt.Errorf("procinfo: Process32Next: %w", err)
	}
	s.procs, s.taken = procs, taken
	return procs, nil
}

type cachedProc struct {
	p       *Process
	created uint64
	at      time.Time
}

var processCache struct {
	sync.Mutex
	m map[uint32]cachedProc
}

// cachedProcess returns a recent ByPID result for the same process
// instance (same PID and creation time).
func cachedProcess(pid uint32, created uint64) *Process {
	c := &processCache
	c.Lock()
	defer c.Unlock()
	if e, ok := c.m[pid]; ok && e.created == created && time.Since(e.at) < processCacheTTL {
		return e.p
	}
	return nil
}

func storeProcess(pid uint32, created uint64, p *Process) {
	c := &processCache
	c.Lock()
	defer c.Unlock()
	if c.m == nil {
		c.m = map[uint32]cachedProc{}
	}
	now := time.Now()
	if len(c.m) >= 1024 {
		for k, e := range c.m {
			if now.Sub(e.at) >= processCacheTTL {
				delete(c.m, k)
			}
		}
	}
	c.m[pid] = cachedProc{p: p, created: created, at: now}
}
