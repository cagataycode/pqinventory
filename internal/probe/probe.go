// Package probe checks live TLS and SSH servers for post-quantum key exchange.
//
// It only reads what a server says during the handshake: which key exchange it
// picks or offers, and which certificate or host key types it has. It never
// logs in and sends no data over the connection.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/scan"
)

// Target is one server to probe.
type Target struct {
	Proto string // "tls" or "ssh"
	Host  string
	Port  string
}

// Addr is host:port, as findings name the server.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, t.Port) }

func (t Target) String() string { return t.Addr() + " (" + strings.ToUpper(t.Proto) + ")" }

var defaultPorts = map[string]string{"tls": "443", "ssh": "22"}

// ParseTarget reads "example.com", "example.com:8443", "https://example.com/x",
// "tls://10.0.0.5:636", "ssh://git@example.com", "git@example.com" or
// "example.com:22". Port 22 and user@host mean SSH; everything else is TLS.
func ParseTarget(s string) (Target, error) {
	orig := s
	proto := ""
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		switch strings.ToLower(scheme) {
		case "https", "tls":
			proto = "tls"
		case "ssh":
			proto = "ssh"
		default:
			return Target{}, fmt.Errorf("%q: unsupported scheme %q (want https, tls or ssh)", orig, scheme)
		}
		s = rest
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
	}
	if i := strings.LastIndex(s, "@"); i >= 0 { // git@github.com
		s = s[i+1:]
		if proto == "" {
			proto = "ssh"
		}
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil { // no port
		host, port = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), ""
	}
	if host == "" {
		return Target{}, fmt.Errorf("%q: no host name", orig)
	}
	if proto == "" {
		proto = "tls"
		if port == "22" {
			proto = "ssh"
		}
	}
	if port == "" {
		port = defaultPorts[proto]
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return Target{}, fmt.Errorf("%q: bad port %q", orig, port)
	}
	return Target{Proto: proto, Host: host, Port: port}, nil
}

// Options control a probe.
type Options struct {
	Timeout time.Duration   // per handshake; default 10s
	Context context.Context // optional; cancelling it hangs up on every server
}

// parallel is how many servers are probed at once.
const parallel = 8

// Run probes each target. Servers that can't be reached are listed in Errors.
func Run(targets []Target, opts Options) *scan.Result {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	type outcome struct {
		fs  []finding.Finding
		err error
	}
	results := make([]outcome, len(targets))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			var o outcome
			switch {
			case ctx.Err() != nil:
				o.err = ctx.Err()
			case t.Proto == "tls":
				o.fs, o.err = probeTLS(ctx, t, opts.Timeout)
			case t.Proto == "ssh":
				o.fs, o.err = probeSSH(ctx, t, opts.Timeout)
			default:
				o.err = errors.New("unknown protocol " + t.Proto)
			}
			results[i] = o
		})
	}
	wg.Wait()

	res := &scan.Result{}
	for i, o := range results {
		if o.err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", targets[i], o.err))
			continue
		}
		res.ServersProbed++
		res.Findings = append(res.Findings, o.fs...)
	}
	// Riskiest first; servers keep the order they were given in.
	slices.SortStableFunc(res.Findings, func(a, b finding.Finding) int { return int(b.Risk) - int(a.Risk) })
	return res
}
