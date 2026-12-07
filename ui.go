package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/cagataycode/pqinventory/internal/banner"
	"github.com/cagataycode/pqinventory/internal/ui"
)

// runUI serves the web interface until Ctrl+C.
func runUI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqinventory ui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 0, "port to listen on (default: a free one)")
	noOpen := fs.Bool("no-open", false, "don't open the browser")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: pqinventory ui [flags] [path]\n\nOpens the scanner in your browser. It starts by scanning where keys usually\nlive on this computer, or path if you give one. It only serves this machine.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		return exitForParse(err)
	}
	if len(paths) > 1 {
		fmt.Fprintln(stderr, "pqinventory ui: give at most one path")
		return 2
	}
	start := "" // the general scan
	if len(paths) == 1 {
		start = paths[0]
	}

	srv, err := ui.New(ui.Options{Addr: fmt.Sprintf("127.0.0.1:%d", *port), DefaultPath: start, Version: version})
	if err != nil {
		fmt.Fprintln(stderr, "pqinventory ui:", err)
		return 2
	}

	if isTerminal(stdout) {
		banner.Print(stdout, version, banner.DetectMode())
	}
	fmt.Fprintf(stdout, "  Scanner running at %s\n  Only this machine can reach it. Press Ctrl+C to stop.\n\n", srv.URL())
	if !*noOpen {
		if err := openBrowser(srv.URL()); err != nil {
			fmt.Fprintln(stderr, "  Couldn't open a browser; open the link above yourself.")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.Serve(); err != nil {
		fmt.Fprintln(stderr, "pqinventory ui:", err)
		return 2
	}
	fmt.Fprintln(stdout, "\n  Stopped.")
	return 0
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}
