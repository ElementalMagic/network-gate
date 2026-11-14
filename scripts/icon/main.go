// Command icon draws the netgate app icon (a shield with a check mark) as a
// 1024×1024 PNG: go run ./scripts/icon out.png
package main

import (
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

type pt struct{ x, y float64 }

func main() {
	const size, ss = 1024, 3 // supersampling per axis
	shield := []pt{{0.5, 0.17}, {0.765, 0.26}, {0.765, 0.50}}
	for i := 1; i <= 24; i++ { // right flank: quadratic curve down to the tip
		t := float64(i) / 24
		shield = append(shield, quad(pt{0.765, 0.50}, pt{0.75, 0.72}, pt{0.5, 0.855}, t))
	}
	for i := len(shield) - 2; i >= 1; i-- { // mirror for the left flank
		shield = append(shield, pt{1 - shield[i].x, shield[i].y})
	}
	check := []pt{{0.375, 0.515}, {0.47, 0.61}, {0.645, 0.405}}

	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	top, bottom := [3]float64{0x3b, 0x7c, 0xf6}, [3]float64{0x1e, 0x3f, 0xae}
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var bgN, whiteN int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) / size
					y := (float64(py) + (float64(sy)+0.5)/ss) / size
					if !inRoundRect(x, y, 0.1, 0.1, 0.9, 0.9, 0.185) {
						continue
					}
					bgN++
					if inPoly(shield, x, y) && distPolyline(check, x, y) > 0.034 {
						whiteN++
					}
				}
			}
			if bgN == 0 {
				continue
			}
			t := float64(py) / size
			var c [3]float64
			for i := range c {
				bgc := top[i] + (bottom[i]-top[i])*t
				c[i] = (bgc*float64(bgN-whiteN) + 255*float64(whiteN)) / float64(bgN)
			}
			img.SetNRGBA(px, py, color.NRGBA{uint8(c[0]), uint8(c[1]), uint8(c[2]), uint8(255 * bgN / (ss * ss))})
		}
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		panic(err)
	}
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
		a, b := p[i], p[i+1]
		dx, dy := b.x-a.x, b.y-a.y
		t := math.Max(0, math.Min(1, ((x-a.x)*dx+(y-a.y)*dy)/(dx*dx+dy*dy)))
		best = math.Min(best, math.Hypot(x-(a.x+t*dx), y-(a.y+t*dy)))
	}
	return best
}
