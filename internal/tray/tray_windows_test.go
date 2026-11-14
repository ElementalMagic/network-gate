package tray

import (
	"image"
	"image/color"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The structs must match the Win32 layout, or Shell_NotifyIcon rejects
// them (or reads garbage).
func TestStructSizes(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("sizes below are for 64-bit Windows")
	}
	for _, c := range []struct {
		name      string
		got, want uintptr
	}{
		{"NOTIFYICONDATAW", unsafe.Sizeof(notifyIconData{}), 976},
		{"WNDCLASSEXW", unsafe.Sizeof(wndClassEx{}), 80},
		{"MSG", unsafe.Sizeof(msg{}), 48},
		{"ICONINFO", unsafe.Sizeof(iconInfo{}), 32},
		{"BITMAPV5HEADER", unsafe.Sizeof(bitmapV5Header{}), 124},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d bytes, want %d", c.name, c.got, c.want)
		}
	}
}

func TestCopyUTF16(t *testing.T) {
	dst := make([]uint16, 8)
	copyUTF16(dst, "netgate: защита работает")
	if got := windows.UTF16ToString(dst); got != "netgat…" {
		t.Errorf("cut: %q", got)
	}
	copyUTF16(dst, "ok")
	if got := windows.UTF16ToString(dst); got != "ok" {
		t.Errorf("short: %q", got)
	}
}

func TestMakeIcon(t *testing.T) {
	img := image.NewNRGBA(image.Rect(0, 0, 16, 16))
	img.SetNRGBA(8, 8, color.NRGBA{255, 0, 0, 255})
	h := makeIcon(img)
	if h == 0 {
		t.Fatal("makeIcon failed")
	}
	destroyIcon(h)
}
