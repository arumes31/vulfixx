package web

import (
	"crypto/rand"
	"fmt"
	"image"
	"image/color"
	"math"
	"math/big"
)

// captchaGlyphs are the lines of each character on a grid 2 wide and 4 high,
// as x1, y1, x2, y2 for every line.
var captchaGlyphs = map[rune][]float64{
	'1': {0, 1, 1, 0, 1, 0, 1, 4},
	'2': {0, 0, 2, 0, 2, 0, 2, 2, 2, 2, 0, 2, 0, 2, 0, 4, 0, 4, 2, 4},
	'3': {0, 0, 2, 0, 2, 0, 2, 4, 0, 2, 2, 2, 0, 4, 2, 4},
	'4': {0, 0, 0, 2, 0, 2, 2, 2, 2, 0, 2, 4},
	'5': {2, 0, 0, 0, 0, 0, 0, 2, 0, 2, 2, 2, 2, 2, 2, 4, 2, 4, 0, 4},
	'6': {2, 0, 0, 0, 0, 0, 0, 4, 0, 4, 2, 4, 2, 4, 2, 2, 2, 2, 0, 2},
	'7': {0, 0, 2, 0, 2, 0, 1, 4},
	'8': {0, 0, 2, 0, 2, 0, 2, 4, 2, 4, 0, 4, 0, 4, 0, 0, 0, 2, 2, 2},
	'9': {2, 2, 0, 2, 0, 2, 0, 0, 0, 0, 2, 0, 2, 0, 2, 4, 2, 4, 0, 4},
	'+': {1, 1, 1, 3, 0, 2, 2, 2},
	'=': {0, 1.4, 2, 1.4, 0, 2.6, 2, 2.6},
	'?': {0, 0, 2, 0, 2, 0, 2, 2, 2, 2, 1, 2, 1, 2, 1, 2.8, 1, 3.9, 1, 4},
}

// captchaDigit returns a random number from 1 to 9.
func captchaDigit() int {
	n, _ := rand.Int(rand.Reader, big.NewInt(9))
	return int(n.Int64()) + 1
}

// drawCaptcha draws "a + b = ?" with slightly moved lines. It is pixels only: the task
// used to be readable as text in the SVG source.
func drawCaptcha(a, b int) image.Image {
	img := image.NewPaletted(image.Rect(0, 0, 240, 80), color.Palette{
		color.RGBA{0x1a, 0x1a, 0x1a, 0xff}, color.RGBA{0x00, 0xf2, 0xfe, 0xff}, color.RGBA{0x00, 0x5a, 0x60, 0xff},
	})
	jitter := func(limit float64) float64 {
		return (float64(captchaDigit()) - 5) / 4 * limit
	}
	line := func(x1, y1, x2, y2, radius float64, c uint8) {
		steps := math.Max(1, 2*math.Hypot(x2-x1, y2-y1))
		for s := 0.0; s <= steps; s++ {
			cx, cy := x1+(x2-x1)*s/steps, y1+(y2-y1)*s/steps
			for y := int(cy - radius); y <= int(cy+radius)+1; y++ {
				for x := int(cx - radius); x <= int(cx+radius)+1; x++ {
					if math.Hypot(float64(x)-cx, float64(y)-cy) <= radius {
						img.SetColorIndex(x, y, c)
					}
				}
			}
		}
	}
	for range 3 {
		line(0, 40+jitter(35), 240, 40+jitter(35), 1, 2)
	}
	for i, r := range fmt.Sprintf("%d+%d=?", a, b) {
		left, top := 22+float64(i)*44+jitter(5), 20+jitter(8)
		glyph := captchaGlyphs[r]
		for p := 0; p < len(glyph); p += 4 {
			line(left+glyph[p]*10+jitter(1.5), top+glyph[p+1]*10+jitter(1.5), left+glyph[p+2]*10+jitter(1.5), top+glyph[p+3]*10+jitter(1.5), 2.2, 1)
		}
	}
	return img
}
