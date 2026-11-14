package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCopyIfDifferent(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	os.WriteFile(src, []byte("v1"), 0o644)
	if err := copyIfDifferent(src, dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v1" {
		t.Fatalf("copy = %q", b)
	}
	// Windows has no unix permission bits (only read-only), so skip the mode check there.
	if st, _ := os.Stat(dst); runtime.GOOS != "windows" && st.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
	os.WriteFile(src, []byte("v2"), 0o644)
	if err := copyIfDifferent(src, dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "v2" {
		t.Fatalf("changed file not copied: %q", b)
	}
	if v := fullVersion(); len(v) < len(version)+13 || v[:len(version)] != version {
		t.Errorf("fullVersion = %q", v)
	}
}
