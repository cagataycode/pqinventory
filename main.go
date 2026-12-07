// Command pqinventory finds quantum-vulnerable and weak cryptography on this
// computer or in a project.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cagataycode/pqinventory/internal/banner"
	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/report"
	"github.com/cagataycode/pqinventory/internal/scan"
)

var version = "0.1.0-dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// parseInterspersed allows flags before and after the path: pqinventory ./repo --format json
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var paths []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return paths, nil
		}
		paths = append(paths, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// exitForParse turns a flag parse error into an exit code.
func exitForParse(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}

// run returns the exit code: 0 ok, 1 findings at or above --fail-on, 2 usage or scan error.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "ui" {
		return runUI(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "probe" {
		return runProbe(args[1:], stdout, stderr)
	}

	fs := flag.NewFlagSet("pqinventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table or json")
	minRiskFlag := fs.String("min-risk", "ok", "only report findings at or above this risk: ok, low, medium, high, critical")
	failOnFlag := fs.String("fail-on", "", "exit with code 1 if any finding is at or above this risk (for CI)")
	scopeFlag := fs.String("scope", "common", "what a scan without a path covers: common (where keys usually live), home (also your whole home folder) or disk (everything you can read)")
	noGitignore := fs.Bool("no-gitignore", false, "also scan paths listed in .gitignore (when scanning a path)")
	maxSize := fs.Int("max-size", scan.DefaultMaxFileSize>>20, "read files up to this many MiB; bigger ones are listed as not read")
	verbose := fs.Bool("verbose", false, "show reasons, fingerprints and every location")
	fs.BoolVar(verbose, "v", false, "short for --verbose")
	noBanner := fs.Bool("no-banner", false, "don't print the banner")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		if isTerminal(stderr) {
			banner.Print(stderr, version, banner.DetectMode())
		}
		fmt.Fprintf(stderr, "Usage:\n"+
			"  pqinventory [flags]            scan this computer where keys usually live (--scope looks further)\n"+
			"  pqinventory [flags] path       scan one folder or file\n"+
			"  pqinventory probe server...    check live TLS and SSH servers (see pqinventory probe -h)\n"+
			"  pqinventory ui [path]          open the scanner in your browser\n\nFlags:\n")
		fs.PrintDefaults()
	}

	paths, err := parseInterspersed(fs, args)
	if err != nil {
		return exitForParse(err)
	}
	if *showVersion {
		fmt.Fprintln(stdout, "pqinventory", version)
		return 0
	}
	if len(paths) > 1 {
		fmt.Fprintln(stderr, "pqinventory: give one path to scan")
		return 2
	}
	scopeSet := false
	fs.Visit(func(f *flag.Flag) { scopeSet = scopeSet || f.Name == "scope" })
	if scopeSet && len(paths) == 1 {
		fmt.Fprintln(stderr, "pqinventory: --scope is for scanning this computer; give a path or --scope, not both")
		return 2
	}
	scope, err := scan.ParseScope(*scopeFlag)
	if err != nil {
		fmt.Fprintln(stderr, "pqinventory: --scope:", err)
		return 2
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "pqinventory: unknown format %q (want table or json)\n", *format)
		return 2
	}
	if *maxSize < 1 || *maxSize > 1024 {
		fmt.Fprintln(stderr, "pqinventory: --max-size: give a size in MiB from 1 to 1024")
		return 2
	}
	minRisk, err := finding.ParseRisk(*minRiskFlag)
	if err != nil {
		fmt.Fprintln(stderr, "pqinventory: --min-risk:", err)
		return 2
	}
	var failOn finding.Risk
	if *failOnFlag != "" {
		if failOn, err = finding.ParseRisk(*failOnFlag); err != nil {
			fmt.Fprintln(stderr, "pqinventory: --fail-on:", err)
			return 2
		}
	}

	opts := scan.Options{UseGitignore: !*noGitignore, MaxFileSize: int64(*maxSize) << 20}
	var prog *progress
	if isTerminal(stderr) {
		prog = &progress{w: stderr, start: time.Now()}
		opts.Progress = prog.update
	}
	var res *scan.Result
	if len(paths) == 1 {
		res, err = scan.Run(paths[0], opts)
	} else {
		res, err = scan.RunGeneral(scope, opts)
	}
	prog.done()
	if err != nil {
		fmt.Fprintln(stderr, "pqinventory:", err)
		return 2
	}

	var shown []finding.Finding
	for _, f := range res.Findings {
		if f.Risk >= minRisk {
			shown = append(shown, f)
		}
	}

	if *format == "json" {
		if err := report.JSON(stdout, version, res, shown); err != nil {
			fmt.Fprintln(stderr, "pqinventory:", err)
			return 2
		}
	} else {
		// The banner is for people: never in JSON, pipes or CI logs.
		if !*noBanner && isTerminal(stdout) {
			banner.Print(stdout, version, banner.DetectMode())
		}
		report.Table(stdout, res, shown, report.Options{Color: useColor(stdout), Verbose: *verbose})
		for _, e := range res.Errors {
			fmt.Fprintln(stderr, "warning:", e)
		}
	}

	if *failOnFlag != "" {
		for _, f := range res.Findings {
			if f.Risk >= failOn {
				return 1
			}
		}
	}
	return 0
}

// progress keeps a running file count on the terminal while a long scan
// runs. It stays quiet for the first second, so quick scans don't flicker.
type progress struct {
	w           io.Writer
	start, last time.Time
	shown       bool
}

func (p *progress) update(files int) {
	now := time.Now()
	if now.Sub(p.start) < time.Second || now.Sub(p.last) < 100*time.Millisecond {
		return
	}
	p.last, p.shown = now, true
	fmt.Fprintf(p.w, "\r\x1b[KScanning… %s files read", report.Count(files))
}

// done clears the count. It does nothing on a nil progress.
func (p *progress) done() {
	if p != nil && p.shown {
		fmt.Fprint(p.w, "\r\x1b[K")
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func useColor(w io.Writer) bool {
	return os.Getenv("NO_COLOR") == "" && isTerminal(w)
}
