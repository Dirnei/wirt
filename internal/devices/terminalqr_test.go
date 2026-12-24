package devices

import (
	"image"
	"image/color"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// TestTerminalQR draws the characters black on white, as the terminal does, and scans them.
func TestTerminalQR(t *testing.T) {
	const want = "otpauth://totp/Wirt:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Wirt"
	s, err := TerminalQR(want)
	if err != nil {
		t.Fatal(err)
	}
	const px = 4
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	width := len([]rune(lines[0]))
	if width > 80 {
		t.Errorf("%d columns do not fit a terminal", width)
	}
	img := image.NewGray(image.Rect(0, 0, width*px, len(lines)*2*px))
	for y, l := range lines {
		for x, r := range []rune(l) {
			for half, black := range []bool{r == '█' || r == '▀', r == '█' || r == '▄'} {
				for i := 0; i < px*px; i++ {
					c := color.Gray{Y: 255}
					if black {
						c.Y = 0
					}
					img.SetGray(x*px+i%px, (y*2+half)*px+i/px, c)
				}
			}
		}
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		t.Fatal(err)
	}
	got, err := qrcode.NewQRCodeReader().Decode(bmp, nil)
	if err != nil {
		t.Fatalf("does not scan: %v", err)
	}
	if got.GetText() != want {
		t.Errorf("scanned %q", got.GetText())
	}
}
