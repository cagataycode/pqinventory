//go:build !(darwin || linux)

package banner

import "os"

// ttyWidth can't ask the terminal on this system; COLUMNS is used instead.
func ttyWidth(*os.File) int { return 0 }
