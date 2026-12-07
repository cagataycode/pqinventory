package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/cagataycode/pqinventory/internal/banner"
	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/probe"
	"github.com/cagataycode/pqinventory/internal/report"
)

// runProbe checks live servers: pqinventory probe example.com git@example.com
func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqinventory probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "table", "output format: table or json")
	minRiskFlag := fs.String("min-risk", "ok", "only report findings at or above this risk: ok, low, medium, high, critical")
	failOnFlag := fs.String("fail-on", "", "exit with code 1 if any finding is at or above this risk (for CI)")
	timeout := fs.Duration("timeout", 10*time.Second, "how long to wait for each handshake")
	verbose := fs.Bool("verbose", false, "show reasons, details and notes")
	fs.BoolVar(verbose, "v", false, "short for --verbose")
	noBanner := fs.Bool("no-banner", false, "don't print the banner")
	fs.Usage = func() {
		if isTerminal(stderr) {
			banner.Print(stderr, version, banner.DetectMode())
		}
		fmt.Fprint(stderr, `Usage:
  pqinventory probe [flags] server...

Checks whether servers use post-quantum key exchange. pqinventory reads what each
server offers during the handshake and hangs up: it never logs in and sends
no data over the connection. Only probe servers you own or may test.

Servers:
  example.com, example.com:8443, https://example.com   TLS (default port 443)
  example.com:22, git@example.com, ssh://example.com   SSH (default port 22)
  tls://example.com:636                                TLS on any port

Flags:
`)
		fs.PrintDefaults()
	}

	args, err := parseInterspersed(fs, args)
	if err != nil {
		return exitForParse(err)
	}
	if len(args) == 0 {
		fs.Usage()
		return 2
	}
	if *format != "table" && *format != "json" {
		fmt.Fprintf(stderr, "pqinventory: unknown format %q (want table or json)\n", *format)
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
	var targets []probe.Target
	for _, a := range args {
		t, err := probe.ParseTarget(a)
		if err != nil {
			fmt.Fprintln(stderr, "pqinventory:", err)
			return 2
		}
		targets = append(targets, t)
	}

	res := probe.Run(targets, probe.Options{Timeout: *timeout})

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
		if !*noBanner && isTerminal(stdout) {
			banner.Print(stdout, version, banner.DetectMode())
		}
		if res.ServersProbed > 0 {
			report.Table(stdout, res, shown, report.Options{Color: useColor(stdout), Verbose: *verbose})
		}
		for _, e := range res.Errors {
			fmt.Fprintln(stderr, "warning:", e)
		}
	}

	if res.ServersProbed == 0 {
		fmt.Fprintln(stderr, "pqinventory: no server could be probed")
		return 2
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
