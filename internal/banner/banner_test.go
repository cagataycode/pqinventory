package banner

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestArtIsRectangular(t *testing.T) {
	for i, line := range art {
		if n := utf8.RuneCountInString(line); n != 54 {
			t.Errorf("line %d is %d columns, want 54", i, n)
		}
	}
}

func TestPrintModes(t *testing.T) {
	var plain, c256, truecolor bytes.Buffer
	Print(&plain, "1", Plain)
	Print(&c256, "1", Color256)
	Print(&truecolor, "1", TrueColor)

	if strings.Contains(plain.String(), "\x1b[") {
		t.Error("plain mode must not contain escape codes")
	}
	if !strings.Contains(c256.String(), "\x1b[38;5;") || strings.Contains(c256.String(), "\x1b[38;2;") {
		t.Error("256-color mode should use only 38;5 codes")
	}
	if !strings.Contains(truecolor.String(), "\x1b[38;2;20;184;166m") { // gradient starts at #14b8a6
		t.Error("truecolor mode should start the gradient at #14b8a6")
	}
	for _, out := range []string{plain.String(), c256.String(), truecolor.String()} {
		if !strings.Contains(out, "post-quantum crypto scanner · v1") {
			t.Error("tagline missing")
		}
	}
}
