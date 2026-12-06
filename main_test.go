package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func fixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.WriteFile(filepath.Join(dir, "old.pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunJSONAndFailOn(t *testing.T) {
	dir := fixtureDir(t)
	var out, errOut bytes.Buffer
	// Flags after the path must work too.
	code := run([]string{dir, "--format", "json", "--fail-on", "high"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr: %s", code, errOut.String())
	}
	var rep struct {
		Summary struct {
			Total  int            `json:"total"`
			Counts map[string]int `json:"counts"`
		} `json:"summary"`
		Findings []struct {
			Risk string `json:"risk"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if rep.Summary.Total != 1 || rep.Findings[0].Risk != "critical" {
		t.Errorf("unexpected report: %+v", rep)
	}
}

func TestRunExitCodes(t *testing.T) {
	dir := fixtureDir(t)
	var out, errOut bytes.Buffer
	if code := run([]string{dir}, &out, &errOut); code != 0 {
		t.Errorf("no --fail-on: exit %d, want 0", code)
	}
	if code := run([]string{"--format", "xml", dir}, &out, &errOut); code != 2 {
		t.Errorf("bad format: exit %d, want 2", code)
	}
	if code := run([]string{filepath.Join(dir, "missing")}, &out, &errOut); code != 2 {
		t.Errorf("missing path: exit %d, want 2", code)
	}
	if code := run([]string{"--max-size", "0", dir}, &out, &errOut); code != 2 {
		t.Errorf("--max-size 0: exit %d, want 2", code)
	}
}

func TestMaxSize(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "big.log"), bytes.Repeat([]byte("x"), 1<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		size    string
		skipped int
	}{{"1", 1}, {"2", 0}} {
		var out, errOut bytes.Buffer
		if code := run([]string{"--format", "json", "--max-size", tt.size, dir}, &out, &errOut); code != 0 {
			t.Fatalf("--max-size %s: exit %d: %s", tt.size, code, errOut.String())
		}
		var got struct {
			Summary struct {
				FilesSkipped int `json:"files_skipped"`
			} `json:"summary"`
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Summary.FilesSkipped != tt.skipped {
			t.Errorf("--max-size %s: skipped %d files, want %d", tt.size, got.Summary.FilesSkipped, tt.skipped)
		}
	}
}
