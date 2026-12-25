package web

import (
	"bytes"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCaptchaIsAnImage(t *testing.T) {
	app := setupTestApp(t, nil)
	rr := httptest.NewRecorder()
	app.CaptchaHandler(rr, httptest.NewRequest(http.MethodGet, "/captcha", nil))
	if ct := rr.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("Content-Type = %q", ct)
	}
	img, err := png.Decode(bytes.NewReader(rr.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 240 || b.Dy() != 80 {
		t.Errorf("size = %v", b)
	}
	// Every number can be drawn, and the same task never gives the same file.
	for d := 1; d <= 9; d++ {
		if n := len(captchaGlyphs[rune('0'+d)]); n == 0 || n%4 != 0 {
			t.Errorf("glyph %d has %d coordinates", d, n)
		}
		drawCaptcha(d, d)
		if n := captchaDigit(); n < 1 || n > 9 {
			t.Errorf("captchaDigit() = %d", n)
		}
	}
	var a, b bytes.Buffer
	_ = png.Encode(&a, drawCaptcha(5, 5))
	_ = png.Encode(&b, drawCaptcha(5, 5))
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("two images of one task are identical")
	}
}
