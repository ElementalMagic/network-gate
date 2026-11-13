// Package eventlog writes connection decisions as JSON Lines and keeps the
// most recent ones in memory (for a future UI).
package eventlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	VerdictAllow = "allow"
	VerdictBlock = "block"
	VerdictError = "error" // e.g. DNS failure for a destination nobody watches
)

type Event struct {
	Time              time.Time `json:"time"`
	Verdict           string    `json:"verdict"`
	Reason            string    `json:"reason,omitempty"`
	Proto             string    `json:"proto"`
	Client            string    `json:"client,omitempty"`
	Host              string    `json:"host"`
	Port              uint16    `json:"port"`
	Rule              string    `json:"rule,omitempty"`
	Action            string    `json:"action"`
	DestIP            string    `json:"dest_ip,omitempty"`
	DestCountry       string    `json:"dest_country,omitempty"`
	Interface         string    `json:"interface,omitempty"`
	VisibleIP         string    `json:"visible_ip,omitempty"`
	VisibleCountry    string    `json:"visible_country,omitempty"`
	VisibleCountryAlt string    `json:"visible_country_alt,omitempty"` // echo service's opinion when it differs
	SourceInterface   string    `json:"source_interface,omitempty"`
	SourceIP          string    `json:"source_ip,omitempty"`
	SourceCountry     string    `json:"source_country,omitempty"`
	AllowedCountries  []string  `json:"allowed_countries,omitempty"`
	DecisionMs        float64   `json:"decision_ms"`

	Backend      string `json:"backend,omitempty"` // proxy | pf | windivert
	Transport    string `json:"transport,omitempty"`
	PID          int    `json:"pid,omitempty"`
	Process      string `json:"process,omitempty"`       // executable name
	ProcessPath  string `json:"process_path,omitempty"`  // full path
	ProcessChain string `json:"process_chain,omitempty"` // "curl ← zsh ← Terminal"
	Count        int    `json:"count,omitempty"`         // >1 when repeated blocks were merged
}

type Writer struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	f       *os.File
	size    int64
	ring    []Event
	next    int
	full    bool
	subs    map[chan Event]struct{}
}

// Open appends to path, rotating it to path+".1" once it exceeds maxSize bytes.
func Open(path string, maxSize int64, keepRecent int) (*Writer, error) {
	if keepRecent <= 0 {
		keepRecent = 500
	}
	w := &Writer{path: path, maxSize: maxSize, ring: make([]Event, keepRecent), subs: map[chan Event]struct{}{}}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) open() error {
	if err := os.MkdirAll(filepath.Dir(w.path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

// Write records one event. Errors are returned but the event is still kept in memory.
func (w *Writer) Write(e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	w.ring[w.next] = e
	w.next = (w.next + 1) % len(w.ring)
	if w.next == 0 {
		w.full = true
	}
	for ch := range w.subs {
		select {
		case ch <- e:
		default: // slow subscriber: drop rather than block the data path
		}
	}
	if w.f == nil {
		return os.ErrClosed
	}
	if w.maxSize > 0 && w.size+int64(len(line)) > w.maxSize {
		w.f.Close()
		w.f = nil
		if err := os.Rename(w.path, w.path+".1"); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := w.open(); err != nil {
			return err
		}
	}
	n, err := w.f.Write(line)
	w.size += int64(n)
	return err
}

// Recent returns up to n most recent events, newest first.
func (w *Writer) Recent(n int) []Event {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := w.next
	if w.full {
		total = len(w.ring)
	}
	if n <= 0 || n > total {
		n = total
	}
	out := make([]Event, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, w.ring[(w.next-i+len(w.ring))%len(w.ring)])
	}
	return out
}

// Subscribe returns a channel receiving every new event and a cancel func.
// Events are dropped for a subscriber that does not keep up.
func (w *Writer) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 256)
	w.mu.Lock()
	w.subs[ch] = struct{}{}
	w.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			w.mu.Lock()
			delete(w.subs, ch)
			w.mu.Unlock()
		})
	}
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}
