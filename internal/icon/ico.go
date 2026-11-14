package icon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/png"
)

// ICO encodes square images (up to 256 px) as a Windows .ico file with
// PNG-compressed entries, which Windows Vista and later read.
func ICO(imgs ...image.Image) ([]byte, error) {
	var out bytes.Buffer
	le := binary.LittleEndian
	out.Write(le.AppendUint16(le.AppendUint16(le.AppendUint16(nil, 0), 1), uint16(len(imgs)))) // ICONDIR
	data := make([][]byte, len(imgs))
	offset := 6 + 16*len(imgs)
	for i, img := range imgs {
		b := img.Bounds()
		if b.Dx() != b.Dy() || b.Dx() < 1 || b.Dx() > 256 {
			return nil, errors.New("icon: ICO images must be square, 1–256 px")
		}
		var p bytes.Buffer
		if err := png.Encode(&p, img); err != nil {
			return nil, err
		}
		data[i] = p.Bytes()
		size := byte(b.Dx()) // 256 is written as 0
		e := []byte{size, size, 0, 0}
		e = le.AppendUint16(e, 1)  // planes
		e = le.AppendUint16(e, 32) // bits per pixel
		e = le.AppendUint32(e, uint32(len(data[i])))
		e = le.AppendUint32(e, uint32(offset))
		out.Write(e) // ICONDIRENTRY
		offset += len(data[i])
	}
	for _, d := range data {
		out.Write(d)
	}
	return out.Bytes(), nil
}
