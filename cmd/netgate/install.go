package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// buildID identifies this exact binary (a hash of the executable), so the
// launcher can tell that the running service is an older build.
var buildID = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return "unknown"
	}
	f, err := os.Open(exe)
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
})

func fullVersion() string { return version + "+" + buildID() }

// installBinary copies the running executable into a directory only
// administrators can write, under a name unique to this build, and returns
// the copy's path. The service runs the copy: root never executes a file the
// user could replace, and rebuilding or moving the app (or, on Windows,
// overwriting an exe that is in use) does not interfere with the service.
func installBinary(exe string) (string, error) {
	dir := systemDir()
	if dir == "" {
		return exe, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := "netgate-" + buildID()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	target := filepath.Join(dir, name)
	if err := copyIfDifferent(exe, target, 0o755); err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" { // the packet driver must sit next to the exe
		for _, f := range []string{"WinDivert.dll", "WinDivert64.sys"} {
			src := filepath.Join(filepath.Dir(exe), f)
			if _, err := os.Stat(src); err == nil {
				_ = copyIfDifferent(src, filepath.Join(dir, f), 0o644) // in use by a running service: same file
			}
		}
	}
	return target, nil
}

// removeOldBinaries deletes other builds' copies (best effort: one may still
// be running until the service restarts).
func removeOldBinaries(keep string) {
	dir := systemDir()
	if dir == "" {
		return
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "netgate-") && filepath.Join(dir, e.Name()) != keep {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func systemDir() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/netgate"
	case "windows":
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			return filepath.Join(pf, "netgate")
		}
	}
	return ""
}

func copyIfDifferent(src, dst string, mode os.FileMode) error {
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && a.Size() == b.Size() && sameHash(src, dst) {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".netgate-copy-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func sameHash(a, b string) bool {
	ha, hb := fileHash(a), fileHash(b)
	return ha != "" && ha == hb
}

func fileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
