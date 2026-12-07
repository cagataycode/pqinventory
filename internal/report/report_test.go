package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/scan"
)

func sshKey(file string, line int, alg string, bits int, fp string) finding.Finding {
	return finding.Finding{File: file, Line: line, Kind: "ssh-public-key", Algorithm: alg, KeyBits: bits,
		Fingerprint: fp, Context: finding.ContextSSHLogin, Risk: finding.Medium, Reason: "r", Fix: "f"}
}

func hostKey(line int, alg string, bits int) finding.Finding {
	return finding.Finding{File: "known_hosts", Line: line, Kind: "ssh-public-key", Algorithm: alg, KeyBits: bits,
		Context: finding.ContextSSHHost, ThirdParty: true, Risk: finding.Low, Reason: "host"}
}

func TestGroupFindings(t *testing.T) {
	fs := []finding.Finding{
		sshKey("id_rsa", 1, "RSA", 3072, "SHA256:a"),
		sshKey("id_rsa.pub", 1, "RSA", 3072, "SHA256:a"), // same key as id_rsa
		sshKey("authorized_keys", 4, "RSA", 3072, "SHA256:b"),
		hostKey(1, "RSA", 2048),
		hostKey(2, "Ed25519", 256),
		hostKey(3, "Ed25519", 256),
	}
	groups := GroupFindings(fs)
	if len(groups) != 2 {
		t.Fatalf("got %d groups, want 2: %+v", len(groups), groups)
	}

	ssh := groups[0]
	if ssh.Keys != 2 || ssh.What() != "2 SSH keys" || ssh.Label != "RSA-3072" {
		t.Errorf("ssh group: keys=%d what=%q label=%q", ssh.Keys, ssh.What(), ssh.Label)
	}
	if got := locations(ssh.Findings, 0); got != "id_rsa, id_rsa.pub, authorized_keys:4" {
		t.Errorf("locations = %q", got)
	}

	hosts := groups[1]
	if hosts.Label != "mixed" || hosts.What() != "3 server keys (known_hosts)" {
		t.Errorf("host group: label=%q what=%q", hosts.Label, hosts.What())
	}
	if got := hosts.Mix(); got != "Ed25519 ×2, RSA-2048 ×1" {
		t.Errorf("mix = %q", got)
	}
}

func TestLineRanges(t *testing.T) {
	tests := map[string][]int{
		"1-5":        {1, 2, 3, 4, 5},
		"1,2":        {1, 2},
		"1-3,7,9-11": {9, 1, 2, 3, 7, 10, 11, 3}, // unsorted, with a duplicate
	}
	for want, in := range tests {
		if got := lineRanges(in); got != want {
			t.Errorf("lineRanges(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestLocationsLimit(t *testing.T) {
	var fs []finding.Finding
	for _, f := range []string{"a", "b", "c", "d", "e"} {
		fs = append(fs, finding.Finding{File: f, Line: 1})
	}
	if got := locations(fs, 3); got != "a, b, c, +2 more" {
		t.Errorf("got %q", got)
	}
}

func TestLocationsCompactLines(t *testing.T) {
	at := func(file string, lines ...int) []finding.Finding {
		var fs []finding.Finding
		for _, l := range lines {
			fs = append(fs, finding.Finding{File: file, Line: l})
		}
		return fs
	}
	var block, scattered []int
	for i := 1; i <= 20; i++ {
		block = append(block, i)
		scattered = append(scattered, i*30)
	}
	tests := []struct {
		fs   []finding.Finding
		max  int
		want string
	}{
		{at("known_hosts", block...), 3, "known_hosts:1-20"},
		{at("known_hosts", 1, 2, 3, 7, 9, 10, 11, 15), 3, "known_hosts:1-3,7,9-11,15"},
		{at("cert.pem", scattered...), 3, "cert.pem (20 entries)"},
		{at("cert.pem", append(scattered, 30)...), 3, "cert.pem (20 entries)"}, // a duplicate counts once
		{at("cert.pem", 30, 60, 90, 120, 150), 0, "cert.pem:30,60,90,120,150"}, // verbose: every line
		// Binary files have no lines: a keystore's key and certificate, or a JKS trust store.
		{at("app.p12", 0, 0), 3, "app.p12"},
		{at("cacerts", make([]int, 90)...), 3, "cacerts (90 entries)"},
		{at("cacerts", make([]int, 90)...), 0, "cacerts"},
	}
	for _, tt := range tests {
		if got := locations(tt.fs, tt.max); got != tt.want {
			t.Errorf("locations(%s, %d) = %q, want %q", tt.fs[0].File, tt.max, got, tt.want)
		}
	}
}

func TestTableCompactAndVerbose(t *testing.T) {
	fs := []finding.Finding{
		sshKey("id_rsa", 1, "RSA", 3072, "SHA256:a"),
		hostKey(1, "RSA", 2048),
	}
	res := &scan.Result{FilesScanned: 2, Findings: fs}

	var compact bytes.Buffer
	Table(&compact, res, fs, Options{})
	out := compact.String()
	for _, want := range []string{"MEDIUM", "Fix: f", "-- For information", "1 finding is someone else's", "--verbose"} {
		if !strings.Contains(out, want) {
			t.Errorf("compact output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "SHA256:a") {
		t.Errorf("compact output should not show fingerprints:\n%s", out)
	}

	var verbose bytes.Buffer
	Table(&verbose, res, fs, Options{Verbose: true})
	if !strings.Contains(verbose.String(), "SHA256:a") || strings.Contains(verbose.String(), "Run with --verbose") {
		t.Errorf("verbose output wrong:\n%s", verbose.String())
	}
}

func TestSkippedFiles(t *testing.T) {
	res := &scan.Result{FilesScanned: 3, Skipped: []string{"video.mp4", "dump.sql"}, MaxFileSize: 2 << 20}

	var compact bytes.Buffer
	Table(&compact, res, nil, Options{})
	out := compact.String()
	// An empty report still says what wasn't read.
	if !strings.Contains(out, "no findings") || !strings.Contains(out, "Didn't read 2 files over 2 MiB") || strings.Contains(out, "video.mp4") {
		t.Errorf("compact output:\n%s", out)
	}
	var verbose bytes.Buffer
	Table(&verbose, res, nil, Options{Verbose: true})
	if !strings.Contains(verbose.String(), "  video.mp4\n") {
		t.Errorf("verbose output should list skipped files:\n%s", verbose.String())
	}

	var js bytes.Buffer
	if err := JSON(&js, "test", res, nil); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Summary Summary  `json:"summary"`
		Skipped []string `json:"skipped"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Summary.FilesSkipped != 2 || len(got.Skipped) != 2 {
		t.Errorf("JSON summary %+v skipped %v", got.Summary, got.Skipped)
	}
}

func TestGitignoredPaths(t *testing.T) {
	res := &scan.Result{FilesScanned: 3, Gitignored: []string{".env", "secrets/prod.key", "dist/"}}

	var compact bytes.Buffer
	Table(&compact, res, nil, Options{})
	want := "Didn't read 2 files and 1 folder listed in .gitignore, where secrets are often kept (--verbose lists them, --no-gitignore reads them)."
	if !strings.Contains(compact.String(), want) || strings.Contains(compact.String(), "prod.key") {
		t.Errorf("compact output:\n%s\nwant %q", compact.String(), want)
	}
	var verbose bytes.Buffer
	Table(&verbose, res, nil, Options{Verbose: true})
	if !strings.Contains(verbose.String(), "  secrets/prod.key\n") || !strings.Contains(verbose.String(), "  dist/\n") {
		t.Errorf("verbose output should list gitignored paths:\n%s", verbose.String())
	}

	one := &scan.Result{FilesScanned: 1, Gitignored: []string{".env"}}
	var single bytes.Buffer
	Table(&single, one, nil, Options{})
	if !strings.Contains(single.String(), "Didn't read 1 file listed in .gitignore, where secrets are often kept (--verbose lists it, --no-gitignore reads it).") {
		t.Errorf("one gitignored file:\n%s", single.String())
	}

	var js bytes.Buffer
	if err := JSON(&js, "test", res, nil); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Summary    Summary  `json:"summary"`
		Gitignored []string `json:"gitignored"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Summary.Gitignored != 3 || len(got.Gitignored) != 3 {
		t.Errorf("JSON summary %+v gitignored %v", got.Summary, got.Gitignored)
	}

	var clean bytes.Buffer
	Table(&clean, &scan.Result{FilesScanned: 1}, nil, Options{})
	if strings.Contains(clean.String(), "gitignore") {
		t.Errorf("nothing gitignored, nothing to say:\n%s", clean.String())
	}
}

func TestGeneralScanSummary(t *testing.T) {
	res := &scan.Result{FilesScanned: 1234, Scope: "common", Locations: []string{"~/.ssh", "/etc/ssh"},
		Denied: []string{"/etc/ssh/ssh_host_ed25519_key", "/private/var/root/"}}
	var out bytes.Buffer
	Table(&out, res, nil, Options{})
	for _, want := range []string{
		"Scanned 1,234 files in the usual key locations: no findings.",
		"Looked in ~/.ssh, /etc/ssh.",
		"--scope home or --scope disk looks further",
		"Couldn't read 1 file and 1 folder: no permission (--verbose lists them).",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}

	var js bytes.Buffer
	if err := JSON(&js, "test", res, nil); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Summary Summary  `json:"summary"`
		Denied  []string `json:"denied"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Summary.Scope != "common" || len(got.Summary.Locations) != 2 || got.Summary.Denied != 2 || len(got.Denied) != 2 {
		t.Errorf("JSON summary %+v denied %v", got.Summary, got.Denied)
	}
}

func TestCount(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567", -4500: "-4,500"} {
		if got := Count(n); got != want {
			t.Errorf("Count(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{2 << 20: "2 MiB", 512 << 10: "512 KiB", 1000: "1000 bytes"} {
		if got := Size(n); got != want {
			t.Errorf("Size(%d) = %q, want %q", n, got, want)
		}
	}
}
