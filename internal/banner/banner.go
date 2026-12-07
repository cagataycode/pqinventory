// Package banner prints the pqinventory wordmark.
package banner

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// art is "PQINVENTORY" in the ANSI Shadow figlet style. Every line is 92 columns.
var art = []string{
	"██████╗  ██████╗ ██╗███╗   ██╗██╗   ██╗███████╗███╗   ██╗████████╗ ██████╗ ██████╗ ██╗   ██╗",
	"██╔══██╗██╔═══██╗██║████╗  ██║██║   ██║██╔════╝████╗  ██║╚══██╔══╝██╔═══██╗██╔══██╗╚██╗ ██╔╝",
	"██████╔╝██║   ██║██║██╔██╗ ██║██║   ██║█████╗  ██╔██╗ ██║   ██║   ██║   ██║██████╔╝ ╚████╔╝ ",
	"██╔═══╝ ██║▄▄ ██║██║██║╚██╗██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║   ██║   ██║   ██║██╔══██╗  ╚██╔╝  ",
	"██║     ╚██████╔╝██║██║ ╚████║ ╚████╔╝ ███████╗██║ ╚████║   ██║   ╚██████╔╝██║  ██║   ██║   ",
	"╚═╝      ╚══▀▀═╝ ╚═╝╚═╝  ╚═══╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ",
}

// Lines returns the wordmark without color, e.g. for the web UI.
func Lines() []string { return art }

type rgb struct{ r, g, b float64 }

// The same teal → blue → violet gradient the web UI uses.
var stops = []rgb{{0x14, 0xb8, 0xa6}, {0x3b, 0x82, 0xf6}, {0x8b, 0x5c, 0xf6}}

func gradient(t float64) rgb {
	seg := t * float64(len(stops)-1)
	i := min(int(seg), len(stops)-2)
	f := seg - float64(i)
	a, b := stops[i], stops[i+1]
	return rgb{a.r + (b.r-a.r)*f, a.g + (b.g-a.g)*f, a.b + (b.b-a.b)*f}
}

// Mode is how much color the terminal can show.
type Mode int

const (
	Plain     Mode = iota // no color (NO_COLOR, or not a terminal)
	Color256              // xterm 256-color palette
	TrueColor             // 24-bit color
)

// DetectMode picks a color mode from the environment. It assumes the
// output is a terminal; callers check that first.
func DetectMode() Mode {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Plain
	}
	switch strings.ToLower(os.Getenv("COLORTERM")) {
	case "truecolor", "24bit":
		return TrueColor
	}
	return Color256
}

func (c rgb) escape(m Mode) string {
	if m == TrueColor {
		return fmt.Sprintf("\x1b[38;2;%d;%d;%dm", int(c.r), int(c.g), int(c.b))
	}
	// Nearest color in the 6×6×6 cube of the 256-color palette.
	q := func(v float64) int { return int(v/255*5 + 0.5) }
	return fmt.Sprintf("\x1b[38;5;%dm", 16+36*q(c.r)+6*q(c.g)+q(c.b))
}

// width is how many columns w shows, or 0 if unknown.
func width(w io.Writer) int {
	if f, ok := w.(*os.File); ok {
		if n := ttyWidth(f); n > 0 {
			return n
		}
	}
	n, _ := strconv.Atoi(os.Getenv("COLUMNS"))
	return n
}

// Print writes the wordmark and a tagline. On a terminal too narrow for the
// wordmark (or of unknown width) it writes the name on one line instead.
func Print(w io.Writer, version string, m Mode) { printWidth(w, version, m, width(w)) }

func printWidth(w io.Writer, version string, m Mode, cols int) {
	const reset, dim = "\x1b[0m", "\x1b[2m"
	lines := art
	if cols < len([]rune(art[0]))+2 {
		lines = []string{"pqinventory"}
	}
	fmt.Fprintln(w)
	for _, line := range lines {
		if m == Plain {
			fmt.Fprintln(w, "  "+line)
			continue
		}
		var b strings.Builder
		b.WriteString("  ")
		cols := []rune(line)
		for i, r := range cols {
			if r == ' ' {
				b.WriteRune(r)
				continue
			}
			b.WriteString(gradient(float64(i) / float64(len(cols)-1)).escape(m))
			b.WriteRune(r)
		}
		b.WriteString(reset)
		fmt.Fprintln(w, b.String())
	}
	tagline := "  post-quantum crypto scanner · v" + version
	if m == Plain {
		fmt.Fprintln(w, tagline)
	} else {
		fmt.Fprintln(w, dim+tagline+reset)
	}
	fmt.Fprintln(w)
}
