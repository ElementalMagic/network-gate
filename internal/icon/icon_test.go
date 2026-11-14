package icon

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"testing"
)

func TestICO(t *testing.T) {
	b, err := ICO(App(16), App(256))
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	if le.Uint16(b[2:]) != 1 || le.Uint16(b[4:]) != 2 {
		t.Fatalf("header % x", b[:6])
	}
	for i, want := range []int{16, 256} {
		e := b[6+16*i:]
		if w := int(e[0]); w != want%256 {
			t.Errorf("entry %d: width byte %d", i, w)
		}
		size, off := le.Uint32(e[8:]), le.Uint32(e[12:])
		img, err := png.Decode(bytes.NewReader(b[off : off+size]))
		if err != nil || img.Bounds().Dx() != want {
			t.Errorf("entry %d: %v %v", i, err, img.Bounds())
		}
	}
}

// Tray icons are transparent around the shield, opaque inside it, and every
// state looks different at the smallest tray size.
func TestTray(t *testing.T) {
	marks := []struct {
		g Gradient
		m Mark
	}{{Blue, MarkCheck}, {Amber, MarkPause}, {Amber, MarkAlert}, {Red, MarkCross}, {Gray, MarkNone}}
	var seen [][]byte
	for _, v := range marks {
		img := Tray(16, v.g, v.m)
		if img.Rect.Dx() != 16 || img.Rect.Dy() != 16 {
			t.Fatalf("size %v", img.Rect)
		}
		if a := img.NRGBAAt(0, 15).A; a != 0 {
			t.Errorf("mark %d: corner alpha %d, want 0", v.m, a)
		}
		if a := img.NRGBAAt(8, 3).A; a != 255 {
			t.Errorf("mark %d: shield alpha %d, want 255", v.m, a)
		}
		for _, s := range seen {
			if bytes.Equal(s, img.Pix) {
				t.Errorf("mark %d looks like another state", v.m)
			}
		}
		seen = append(seen, img.Pix)
	}
}
