package procinfo

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// iphlpEstablished is MIB_TCP_STATE_ESTAB.
const iphlpEstablished = 5

// ListRunning returns every process with its executable path, its program
// description and its TCP connections to other hosts. Processes outside
// session 0 belong to logged-in users.
func ListRunning() ([]Running, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("procinfo: CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(h)
	var list []Running
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		if e.ProcessID == 0 { // System Idle Process
			continue
		}
		list = append(list, Running{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Name: windows.UTF16ToString(e.ExeFile[:])})
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, fmt.Errorf("procinfo: Process32Next: %w", err)
	}
	sockets := tcpRemoteCounts()
	for i := range list {
		r := &list[i]
		pid := uint32(r.PID)
		if img := imageInfo(pid); img.path != "" {
			r.Path = img.path
			r.Name = baseName(img.path)
			r.Description = fileDescription(img.path)
		}
		var session uint32
		if windows.ProcessIdToSessionId(pid, &session) == nil {
			r.User = session != 0
		}
		r.Sockets = sockets[pid]
	}
	return list, nil
}

// tcpRemoteCounts counts established TCP connections to other hosts per PID.
func tcpRemoteCounts() map[uint32]int {
	counts := map[uint32]int{}
	for _, kind := range []iphlpKind{iphlpTCP4, iphlpTCP6} {
		b, err := fetchTable(kind)
		if err != nil {
			continue
		}
		rows, err := parseIphlpTable(b, kind)
		if err != nil {
			continue
		}
		for _, r := range rows {
			if a := r.Remote.Unmap(); r.State == iphlpEstablished && r.PID != 0 && a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() {
				counts[r.PID]++
			}
		}
	}
	return counts
}

var descCache struct {
	sync.Mutex
	m map[string]string
}

// fileDescription returns the FileDescription of the executable's version
// resource ("Google Chrome" for chrome.exe), or "".
func fileDescription(path string) string {
	key := strings.ToLower(path)
	c := &descCache
	c.Lock()
	if d, ok := c.m[key]; ok {
		c.Unlock()
		return d
	}
	c.Unlock()
	d := readDescription(path)
	c.Lock()
	if c.m == nil || len(c.m) > 4096 {
		c.m = map[string]string{}
	}
	c.m[key] = d
	c.Unlock()
	return d
}

func readDescription(path string) string {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return ""
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return ""
	}
	block := unsafe.Pointer(&buf[0])
	// Language/code-page pairs; fall back to US English, Unicode.
	langs := [][2]uint16{{0x0409, 0x04b0}}
	var p unsafe.Pointer
	var n uint32
	if windows.VerQueryValue(block, `\VarFileInfo\Translation`, unsafe.Pointer(&p), &n) == nil && n >= 4 {
		pairs := unsafe.Slice((*[2]uint16)(p), n/4)
		langs = append(append([][2]uint16{}, pairs...), langs...)
	}
	for _, l := range langs {
		sub := fmt.Sprintf(`\StringFileInfo\%04x%04x\FileDescription`, l[0], l[1])
		if windows.VerQueryValue(block, sub, unsafe.Pointer(&p), &n) == nil && n > 0 {
			if s := strings.TrimSpace(windows.UTF16ToString(unsafe.Slice((*uint16)(p), n))); s != "" {
				return s
			}
		}
	}
	return ""
}
