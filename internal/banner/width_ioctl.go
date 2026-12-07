//go:build darwin || linux

package banner

import (
	"os"
	"syscall"
	"unsafe"
)

// ttyWidth is the terminal's width in columns, or 0 if f isn't a terminal.
func ttyWidth(f *os.File) int {
	var ws struct{ rows, cols, x, y uint16 }
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0
	}
	return int(ws.cols)
}
