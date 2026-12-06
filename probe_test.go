package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeCommand(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler()) // Go's defaults: X25519MLKEM768
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()

	var out, errOut bytes.Buffer
	if code := run([]string{"probe", "--format", "json", addr}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	var rep struct {
		Summary struct {
			ServersProbed int `json:"servers_probed"`
		} `json:"summary"`
		Findings []struct {
			File, Kind, Algorithm, Context, Risk string
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ServersProbed != 1 || len(rep.Findings) != 2 {
		t.Fatalf("got %+v", rep)
	}
	kx := rep.Findings[len(rep.Findings)-1] // ok sorts last
	if kx.Kind != "tls-key-exchange" || kx.Algorithm != "X25519MLKEM768" || kx.Risk != "ok" || kx.Context != "tls-server" || kx.File != addr {
		t.Errorf("key exchange: %+v", kx)
	}

	// Table output names the servers, not files.
	out.Reset()
	if code := run([]string{"probe", "--no-banner", addr}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "TLS server") || !strings.Contains(out.String(), "Probed 1 server:") {
		t.Errorf("table output:\n%s", out.String())
	}

	// --fail-on: the certificate's ECDSA or RSA key is medium.
	if code := run([]string{"probe", "--format", "json", "--fail-on", "medium", addr}, &out, &errOut); code != 1 {
		t.Errorf("--fail-on medium: exit %d, want 1", code)
	}
}

func TestProbeCommandErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()

	tests := map[string]struct {
		args   []string
		code   int
		stderr string
	}{
		"no servers":        {[]string{"probe"}, 2, "Usage:"},
		"bad target":        {[]string{"probe", "ftp://example.com"}, 2, "unsupported scheme"},
		"unreachable":       {[]string{"probe", "--timeout", "2s", closed}, 2, "no server could be probed"},
		"bad format":        {[]string{"probe", "--format", "xml", closed}, 2, "unknown format"},
		"help is not error": {[]string{"probe", "-h"}, 0, "never logs in"},
	}
	for name, tt := range tests {
		var out, errOut bytes.Buffer
		if code := run(tt.args, &out, &errOut); code != tt.code || !strings.Contains(errOut.String(), tt.stderr) {
			t.Errorf("%s: exit %d, stderr %q; want exit %d and %q", name, code, errOut.String(), tt.code, tt.stderr)
		}
	}
}
