package banner

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestArtIsRectangular(t *testing.T) {
	for i, line := range art {
		if n := utf8.RuneCountInString(line); n != 92 {
			t.Errorf("line %d is %d columns, want 92", i, n)
		}
	}
}

func TestPrintModes(t *testing.T) {
	var plain, c256, truecolor bytes.Buffer
	printWidth(&plain, "1", Plain, 120)
	printWidth(&c256, "1", Color256, 120)
	printWidth(&truecolor, "1", TrueColor, 120)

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

func TestNarrowTerminal(t *testing.T) {
	for _, cols := range []int{0, 80, 93} {
		var b bytes.Buffer
		printWidth(&b, "1", Plain, cols)
		if out := b.String(); strings.Contains(out, "██") || !strings.Contains(out, "  pqinventory\n") {
			t.Errorf("%d columns: want the one-line name, got %q", cols, out)
		}
	}
	var b bytes.Buffer
	printWidth(&b, "1", Plain, 94)
	if !strings.Contains(b.String(), "██") {
		t.Error("94 columns: want the wordmark")
	}
}
