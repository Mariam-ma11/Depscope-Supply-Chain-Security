package report

import (
	"math"
	"slices"

	"github.com/go-pdf/fpdf"
)

// The cube on the first page is the one from the site. It is built from small
// cubes, and every one that comes out of it is a step, in the colour of its
// label. The place of each step is fixed, so the same result gives the same picture.

const side = 5

type cell struct{ x, y, z int }

func noise(n float64) float64 {
	v := math.Sin(n*127.1+3.7) * 43758.5453
	return v - math.Floor(v)
}

func mix(a, b rgb, t float64) rgb {
	var c rgb
	for i := range c {
		c[i] = int(math.Round(float64(a[i]) + (float64(b[i])-float64(a[i]))*t))
	}
	return c
}

// spread chooses cells on the three visible sides, far from each other.
func spread(n int) []cell {
	var open, out []cell
	for x := range side {
		for y := range side {
			for z := range side {
				if x == side-1 || y == side-1 || z == side-1 {
					open = append(open, cell{x, y, z})
				}
			}
		}
	}
	seed := func(c cell) float64 { return noise(float64(c.x*25 + c.y*5 + c.z + 40)) }
	slices.SortFunc(open, func(a, b cell) int {
		if seed(a) < seed(b) {
			return -1
		}
		return 1
	})
	for len(out) < n && len(open) > 0 {
		best, far := 0, -1.0
		for i, c := range open {
			d := 3.0
			for _, o := range out {
				d = min(d, math.Sqrt(float64((c.x-o.x)*(c.x-o.x)+(c.y-o.y)*(c.y-o.y)+(c.z-o.z)*(c.z-o.z))))
			}
			if d > far {
				best, far = i, d
			}
		}
		out = append(out, open[best])
		open = slices.Delete(open, best, best+1)
	}
	return out
}

// cube draws the picture around the centre cx, cy. One small cube has edges of size s.
func (p page) cube(cx, cy, s float64, counts [4]int) {
	if p.rtl() {
		cx = paper - cx
	}
	limit := [4]int{6, 4, 3, 2}
	reach := [4]float64{1.5, 1.05, 0.7, 0.4}
	var due []int
	for k, n := range counts {
		for range min(n, limit[k]) {
			due = append(due, k)
		}
	}
	steps := map[cell]int{}
	for i, c := range spread(len(due)) {
		steps[c] = due[i]
	}
	type block struct {
		x, y, z float64
		c       rgb
	}
	var all []block
	for x := range side {
		for y := range side {
			for z := range side {
				c := cell{x, y, z}
				b := block{float64(x), float64(y), float64(z), rgb{}}
				f := (float64(x) + float64(z) + float64(side-1-y)*0.4) / 9.6
				b.c = mix(rgb{17, 58, 168}, rgb{12, 126, 200}, min(1, f*2))
				if f > 0.5 {
					b.c = mix(rgb{12, 126, 200}, rgb{8, 214, 226}, f*2-1)
				}
				if k, ok := steps[c]; ok {
					b.c = dots[k]
					// A step leaves the cube on the side it belongs to.
					switch {
					case y == side-1 && (x != side-1 && z != side-1 || noise(float64(x*7+z)) > 0.5):
						b.y += reach[k]
					case x == side-1:
						b.x += reach[k]
					default:
						b.z += reach[k]
					}
				} else if x < side-1 && y < side-1 && z < side-1 {
					// Inside cubes are seen only through the holes.
					b.c = rgb{14, 40, 110}
				}
				all = append(all, b)
			}
		}
	}
	// The cubes at the back are drawn first.
	slices.SortStableFunc(all, func(a, b block) int {
		if a.x+a.y+a.z < b.x+b.y+b.z {
			return -1
		}
		return 1
	})
	const gap = 1.09
	ax, ay := s*math.Cos(math.Pi/6), s*math.Sin(math.Pi/6)
	at := func(x, y, z float64) fpdf.PointType {
		m := float64(side) * gap / 2
		x, y, z = x-m, y-m, z-m
		return fpdf.PointType{X: cx + (x-z)*ax, Y: cy + (x+z)*ay - y*s}
	}
	face := func(c rgb, pts ...fpdf.PointType) {
		p.SetFillColor(c[0], c[1], c[2])
		p.SetDrawColor(c[0], c[1], c[2])
		p.Polygon(pts, "FD")
	}
	p.SetLineWidth(0.25)
	p.SetLineJoinStyle("round")
	for _, b := range all {
		x, y, z := b.x*gap, b.y*gap, b.z*gap
		X, Y, Z := x+1, y+1, z+1
		face(mix(b.c, white, 0.28), at(x, Y, z), at(X, Y, z), at(X, Y, Z), at(x, Y, Z))
		face(b.c, at(x, y, Z), at(X, y, Z), at(X, Y, Z), at(x, Y, Z))
		face(mix(b.c, night, 0.34), at(X, y, z), at(X, y, Z), at(X, Y, Z), at(X, Y, z))
	}
	p.SetLineWidth(0.2)
}
