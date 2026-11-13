// Package procinfo identifies the local process behind a network endpoint and
// matches processes against rule "apps" entries.
package procinfo

import (
	"path/filepath"
	"strings"
)

// Ref identifies one process.
type Ref struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`           // executable base name, e.g. "curl" or "curl.exe"
	Path string `json:"path,omitempty"` // full executable path when known
}

// Process is a process plus its ancestor chain (parent first), which lets a
// rule for "Terminal" cover curl started from a Terminal shell.
type Process struct {
	Ref
	Ancestors []Ref `json:"ancestors,omitempty"`
}

// Matches reports whether the process or any ancestor matches any entry.
//
// An entry matches a process when it equals (case-insensitively) its base
// name with or without ".exe", its full path, or names an app bundle that
// contains the executable ("Terminal", "Terminal.app", "/Applications/Foo.app").
func (p *Process) Matches(entries []string) bool {
	if p == nil {
		return false
	}
	for _, r := range append([]Ref{p.Ref}, p.Ancestors...) {
		for _, e := range entries {
			if refMatches(r, e) {
				return true
			}
		}
	}
	return false
}

// Chain returns "curl ← zsh ← Terminal" for logs.
func (p *Process) Chain() string {
	if p == nil {
		return ""
	}
	parts := []string{p.Name}
	for _, a := range p.Ancestors {
		if a.Name == "" || a.PID <= 1 {
			break
		}
		parts = append(parts, a.Name)
	}
	return strings.Join(parts, " ← ")
}

func refMatches(r Ref, entry string) bool {
	e := strings.TrimSpace(entry)
	if e == "" {
		return false
	}
	el := strings.ToLower(e)
	name := strings.ToLower(r.Name)
	path := strings.ToLower(filepath.ToSlash(r.Path))
	if name != "" && (el == name || el == strings.TrimSuffix(name, ".exe") || el+".exe" == name) {
		return true
	}
	if path == "" {
		return false
	}
	elSlash := strings.ToLower(filepath.ToSlash(e))
	if elSlash == path {
		return true
	}
	// App bundles: "Terminal", "Terminal.app" or a bundle path.
	bundle := strings.TrimSuffix(elSlash, "/")
	if !strings.HasSuffix(bundle, ".app") {
		bundle += ".app"
	}
	if strings.Contains(bundle, "/") {
		return strings.HasPrefix(path, bundle+"/")
	}
	return strings.Contains(path, "/"+bundle+"/")
}
