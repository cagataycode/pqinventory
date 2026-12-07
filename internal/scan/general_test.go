package scan

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// homeOnly keeps the locations inside home, so a test doesn't depend on
// what /etc and friends hold on the machine running it.
func homeOnly(locs []location, home string) []location {
	var out []location
	for _, l := range locs {
		if within(l.path, home) {
			out = append(out, l)
		}
	}
	return out
}

func files(res *Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.File)
	}
	return out
}

func TestParseScope(t *testing.T) {
	for in, want := range map[string]Scope{"common": ScopeCommon, "Home": ScopeHome, " disk ": ScopeDisk} {
		if got, err := ParseScope(in); err != nil || got != want {
			t.Errorf("ParseScope(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseScope("everything"); err == nil {
		t.Error("ParseScope should reject an unknown scope")
	}
}

func TestGeneralScan(t *testing.T) {
	home := t.TempDir()
	rsaKey := pemStr("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(must(rsa.GenerateKey(rand.Reader, 1024))))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	edPub := pemStr("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(pub)))

	write(t, home, ".ssh/old.pem", rsaKey)
	write(t, home, "Library/Application Support/mkcert/rootCA.pem", edPub) // a common location inside ~/Library
	write(t, home, "Library/Mail/attachment.pem", rsaKey)                  // app data: not in a home scan
	write(t, home, ".cache/pkg/test.pem", rsaKey)                          // package cache: never
	write(t, home, "projects/app/deploy.pem", rsaKey)                      // only in a home scan
	write(t, home, "real-docker/ca.pem", edPub)
	if err := os.Symlink(filepath.Join(home, "real-docker"), filepath.Join(home, ".docker")); err != nil {
		t.Fatal(err)
	}

	common := must(runGeneral(homeOnly(plan(ScopeCommon, home), home), ScopeCommon, home, Options{}))
	if got, want := files(common), []string{"~/.ssh/old.pem", "~/.docker/ca.pem", "~/Library/Application Support/mkcert/rootCA.pem"}; !sameSet(got, want) {
		t.Errorf("common scan found %v, want %v", got, want)
	}
	if common.Scope != "common" || !slices.Contains(common.Locations, "~/.ssh") || !slices.Contains(common.Locations, "~/.docker") {
		t.Errorf("common scan: scope %q, locations %v", common.Scope, common.Locations)
	}

	homeRes := must(runGeneral(homeOnly(plan(ScopeHome, home), home), ScopeHome, home, Options{}))
	want := []string{"~/.ssh/old.pem", "~/projects/app/deploy.pem", "~/real-docker/ca.pem",
		"~/Library/Application Support/mkcert/rootCA.pem"}
	if got := files(homeRes); !sameSet(got, want) {
		t.Errorf("home scan found %v, want %v (each once; no ~/Library/Mail, no caches)", got, want)
	}
	// ~/.ssh is inside the home folder, so it isn't walked a second time.
	if got := homeRes.Locations; !slices.Equal(got, []string{"~", "~/Library/Application Support/mkcert"}) {
		t.Errorf("home scan locations = %v", got)
	}
}

func TestGeneralScanCountsDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read anything")
	}
	home := t.TempDir()
	write(t, home, "projects/locked/secret.pem", "x")
	locked := filepath.Join(home, "projects", "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })

	res := must(runGeneral(homeOnly(plan(ScopeHome, home), home), ScopeHome, home, Options{}))
	if !slices.Contains(res.Denied, "~/projects/locked/") || len(res.Errors) != 0 {
		t.Errorf("denied %v, errors %v; want the locked folder counted as denied, not as an error", res.Denied, res.Errors)
	}
}

func TestDiskPlan(t *testing.T) {
	home := "/Users/someone"
	locs := plan(ScopeDisk, home)
	if len(locs) == 0 || locs[0].path != string(filepath.Separator) && !strings.HasSuffix(locs[0].path, `:\`) {
		t.Fatalf("a disk scan should start at the root, got %+v", locs[:1])
	}
	skip := locs[0].skip
	for _, p := range []string{"/proc", "/dev", "/System/Volumes", "/Volumes", home + "/.cache", home + "/go/pkg/mod"} {
		if !skip[filepath.FromSlash(p)] {
			t.Errorf("a disk scan should leave out %s", p)
		}
	}
	if skip[filepath.FromSlash(home+"/Library")] {
		t.Error("a disk scan reads ~/Library; only a home scan leaves it out")
	}
}

func TestDisplayPath(t *testing.T) {
	home := filepath.FromSlash("/Users/someone")
	for in, want := range map[string]string{
		"/Users/someone":            "~",
		"/Users/someone/.ssh/id":    "~/.ssh/id",
		"/Users/someoneelse/.ssh":   "/Users/someoneelse/.ssh",
		"/etc/ssh/ssh_host_rsa_key": "/etc/ssh/ssh_host_rsa_key",
	} {
		if got := displayPath(filepath.FromSlash(in), home); got != want {
			t.Errorf("displayPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
