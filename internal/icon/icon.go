// Package icon draws netgate's icons: the app icon (a white shield with a
// check mark on a blue rounded square) and the tray icons, a colored shield
// whose color and mark show the state.
package icon

import (
	"image"
	"image/color"
	"math"
)

// Mark is the white sign drawn on a tray shield.
type Mark int

const (
	MarkNone  Mark = iota
	MarkCheck      // protected
	MarkPause      // paused
	MarkAlert      // "!": running, but something is wrong
	MarkCross      // not running
)

// Gradient is a vertical fill, top to bottom.
type Gradient struct{ Top, Bottom color.RGBA }

var (
	Blue  = Gradient{color.RGBA{0x3b, 0x7c, 0xf6, 0xff}, color.RGBA{0x1e, 0x3f, 0xae, 0xff}}
	Amber = Gradient{color.RGBA{0xf5, 0xa5, 0x24, 0xff}, color.RGBA{0xb4, 0x6a, 0x02, 0xff}}
	Red   = Gradient{color.RGBA{0xef, 0x44, 0x44, 0xff}, color.RGBA{0xa8, 0x1b, 0x1b, 0xff}}
	Gray  = Gradient{color.RGBA{0x9c, 0xa3, 0xaf, 0xff}, color.RGBA{0x5b, 0x63, 0x70, 0xff}}
)

type pt struct{ x, y float64 }

// shield is the outline in app-icon coordinates (the unit square).
var shield = func() []pt {
	s := []pt{{0.5, 0.17}, {0.765, 0.26}, {0.765, 0.50}}
	for i := 1; i <= 24; i++ { // right flank: quadratic curve down to the tip
		t := float64(i) / 24
		s = append(s, quad(pt{0.765, 0.50}, pt{0.75, 0.72}, pt{0.5, 0.855}, t))
	}
	for i := len(s) - 2; i >= 1; i-- { // mirror for the left flank
		s = append(s, pt{1 - s[i].x, s[i].y})
	}
	return s
}()

var checkMark = []pt{{0.375, 0.515}, {0.47, 0.61}, {0.645, 0.405}}

// App draws the application icon: a white shield with a check mark cut out
// of it, on a blue rounded square.
func App(size int) *image.NRGBA {
	return render(size, Blue, func(x, y float64) (bool, bool) {
		if !inRoundRect(x, y, 0.1, 0.1, 0.9, 0.9, 0.185) {
			return false, false
		}
		return true, inPoly(shield, x, y) && distPolyline(checkMark, x, y) > 0.034
	})
}

// Tray draws a shield that fills the icon, in fill, with a white mark.
// Small sizes (16–32 px) stay legible: the strokes are thicker than the
// app icon's.
func Tray(size int, fill Gradient, mark Mark) *image.NRGBA {
	// The shield spans y 0.17–0.855 in app coordinates: scale it up to
	// fill 96% of the height and center it.
	const k = 0.96 / 0.685
	const hw = 0.052 // stroke half-width, in shield coordinates
	return render(size, fill, func(x, y float64) (bool, bool) {
		sx, sy := (x-0.5)/k+0.5, (y-0.5)/k+0.5125
		if !inPoly(shield, sx, sy) {
			return false, false
		}
		var white bool
		switch mark {
		case MarkCheck:
			white = distPolyline(checkMark, sx, sy) <= hw
		case MarkPause:
			white = distSegment(pt{0.405, 0.38}, pt{0.405, 0.59}, sx, sy) <= hw ||
				distSegment(pt{0.595, 0.38}, pt{0.595, 0.59}, sx, sy) <= hw
		case MarkAlert:
			white = distSegment(pt{0.5, 0.33}, pt{0.5, 0.52}, sx, sy) <= hw ||
				math.Hypot(sx-0.5, sy-0.635) <= hw*1.15
		case MarkCross:
			white = distSegment(pt{0.40, 0.38}, pt{0.60, 0.60}, sx, sy) <= hw ||
				distSegment(pt{0.60, 0.38}, pt{0.40, 0.60}, sx, sy) <= hw
		}
		return true, white
	})
}

// render supersamples shape, which reports for a point of the unit square
// whether it is covered and whether it is white (else the gradient).
func render(size int, fill Gradient, shape func(x, y float64) (covered, white bool)) *image.NRGBA {
	ss := 3 // samples per axis
	if size <= 64 {
		ss = 6 // small icons: smoother edges for little cost
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	top := [3]float64{float64(fill.Top.R), float64(fill.Top.G), float64(fill.Top.B)}
	bottom := [3]float64{float64(fill.Bottom.R), float64(fill.Bottom.G), float64(fill.Bottom.B)}
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var bgN, whiteN int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/float64(ss)) / float64(size)
					y := (float64(py) + (float64(sy)+0.5)/float64(ss)) / float64(size)
					covered, white := shape(x, y)
					if !covered {
						continue
					}
					bgN++
					if white {
						whiteN++
					}
				}
			}
			if bgN == 0 {
				continue
			}
			t := (float64(py) + 0.5) / float64(size)
			var c [3]float64
			for i := range c {
				bgc := top[i] + (bottom[i]-top[i])*t
				c[i] = (bgc*float64(bgN-whiteN) + 255*float64(whiteN)) / float64(bgN)
			}
			img.SetNRGBA(px, py, color.NRGBA{uint8(c[0] + 0.5), uint8(c[1] + 0.5), uint8(c[2] + 0.5), uint8(255 * bgN / (ss * ss))})
		}
	}
	return img
}

func quad(a, c, b pt, t float64) pt {
	u := 1 - t
	return pt{u*u*a.x + 2*u*t*c.x + t*t*b.x, u*u*a.y + 2*u*t*c.y + t*t*b.y}
}

func inRoundRect(x, y, x0, y0, x1, y1, r float64) bool {
	if x < x0 || x > x1 || y < y0 || y > y1 {
		return false
	}
	cx := math.Max(x0+r, math.Min(x, x1-r))
	cy := math.Max(y0+r, math.Min(y, y1-r))
	return (x-cx)*(x-cx)+(y-cy)*(y-cy) <= r*r
}

func inPoly(p []pt, x, y float64) bool {
	in := false
	for i, j := 0, len(p)-1; i < len(p); j, i = i, i+1 {
		if (p[i].y > y) != (p[j].y > y) && x < (p[j].x-p[i].x)*(y-p[i].y)/(p[j].y-p[i].y)+p[i].x {
			in = !in
		}
	}
	return in
}

func distPolyline(p []pt, x, y float64) float64 {
	best := math.Inf(1)
	for i := 0; i+1 < len(p); i++ {
		best = math.Min(best, distSegment(p[i], p[i+1], x, y))
	}
	return best
}

func distSegment(a, b pt, x, y float64) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	t := math.Max(0, math.Min(1, ((x-a.x)*dx+(y-a.y)*dy)/(dx*dx+dy*dy)))
	return math.Hypot(x-(a.x+t*dx), y-(a.y+t*dy))
}
