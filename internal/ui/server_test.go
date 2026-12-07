package ui

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func startServer(t *testing.T, defaultPath string) (*Server, string) {
	t.Helper()
	s, err := New(Options{DefaultPath: defaultPath, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	return s, "http://" + s.ln.Addr().String()
}

// client logs in with the token, as the browser tab does.
func client(t *testing.T, s *Server) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	res, err := c.Get(s.URL())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), `class="wordmark"`) {
		t.Fatalf("login: status %d, body %.200s", res.StatusCode, body)
	}
	return c
}

func get(t *testing.T, c *http.Client, url string, header bool) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if header {
		req.Header.Set("X-PQInventory", "1")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, body
}

func TestRefusesWithoutToken(t *testing.T) {
	s, base := startServer(t, ".")
	plain := &http.Client{}

	for _, path := range []string{"/", "/?token=wrong", "/app.js", "/api/info"} {
		code, _ := get(t, plain, base+path, true)
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Errorf("%s without a valid token: status %d", path, code)
		}
	}
	// The stylesheet is public so the refusal page can be styled.
	if code, _ := get(t, plain, base+"/style.css", false); code != 200 {
		t.Errorf("style.css: status %d", code)
	}
	_ = s
}

func TestTokenBecomesCookieAndLeavesURL(t *testing.T) {
	s, _ := startServer(t, ".")
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := noRedirect.Get(s.URL())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Errorf("status %d, location %q; want a redirect to /", res.StatusCode, res.Header.Get("Location"))
	}
	cookie := res.Header.Get("Set-Cookie")
	for _, want := range []string{cookieName + "=" + s.token, "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie %q is missing %q", cookie, want)
		}
	}
}

func TestAPINeedsHeader(t *testing.T) {
	s, base := startServer(t, ".")
	c := client(t, s)
	if code, _ := get(t, c, base+"/api/info", false); code != http.StatusForbidden {
		t.Errorf("API without X-PQInventory header: status %d, want 403", code)
	}
	code, body := get(t, c, base+"/api/info", true)
	if code != 200 || !strings.Contains(string(body), `"version":"test"`) {
		t.Errorf("API with header: status %d, body %s", code, body)
	}
}

func TestRejectsOtherHosts(t *testing.T) {
	// DNS rebinding: evil.example resolving to 127.0.0.1 still sends its own Host.
	s, base := startServer(t, ".")
	c := client(t, s)
	req, _ := http.NewRequest("GET", base+"/api/info", nil)
	req.Host = "evil.example"
	req.Header.Set("X-PQInventory", "1")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("foreign Host: status %d, want 421", res.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s, base := startServer(t, ".")
	c := client(t, s)
	res, err := c.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	csp := res.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q is missing %q", csp, want)
		}
	}
}

func TestOnlyLoopback(t *testing.T) {
	if _, err := New(Options{Addr: "0.0.0.0:0"}); err == nil {
		t.Error("listening on all interfaces should be refused")
	}
}

func TestScanAPI(t *testing.T) {
	dir := t.TempDir()
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	os.WriteFile(filepath.Join(dir, "old.pem"), key, 0o600)
	os.MkdirAll(filepath.Join(dir, "certs"), 0o755)
	os.MkdirAll(filepath.Join(dir, ".hidden"), 0o755)

	s, base := startServer(t, dir)
	c := client(t, s)

	code, body := get(t, c, base+"/api/scan", true) // empty path = default
	if code != 200 {
		t.Fatalf("scan: status %d, body %s", code, body)
	}
	var res scanResponse
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Summary.Total != 1 || len(res.Groups) != 1 || res.Groups[0].Label != "RSA-1024" || res.Groups[0].Risk.String() != "critical" {
		t.Errorf("unexpected scan result: %+v", res)
	}
	if res.Skipped == nil || len(res.Skipped) != 0 || res.MaxSize != "2 MiB" {
		t.Errorf("skipped = %v, max_size = %q; want [] (not null, for the page) and 2 MiB", res.Skipped, res.MaxSize)
	}
	if res.Gitignored == nil || len(res.Gitignored) != 0 {
		t.Errorf("gitignored = %v, want [] (not null, for the page)", res.Gitignored)
	}

	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".env\n"), 0o600)
	os.WriteFile(filepath.Join(dir, ".env"), key, 0o600)
	for _, tc := range []struct {
		query   string
		ignored int
		total   int
	}{{"", 1, 1}, {"?gitignore=0", 0, 2}} {
		_, body = get(t, c, base+"/api/scan"+tc.query, true)
		res = scanResponse{}
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatal(err)
		}
		if len(res.Gitignored) != tc.ignored || res.Summary.Total != tc.total {
			t.Errorf("scan%s: gitignored %v, %d findings; want %d gitignored, %d findings", tc.query, res.Gitignored, res.Summary.Total, tc.ignored, tc.total)
		}
	}

	code, body = get(t, c, base+"/api/scan?path="+filepath.Join(dir, "missing"), true)
	if code != 400 || !strings.Contains(string(body), "no such file or folder") {
		t.Errorf("missing path: status %d, body %s", code, body)
	}

	_, body = get(t, c, base+"/api/dirs?prefix="+dir+"/c", true)
	if want := `"` + dir + `/certs/"`; !strings.Contains(string(body), want) {
		t.Errorf("dirs: %s, want %s", body, want)
	}
	_, body = get(t, c, base+"/api/dirs?prefix="+dir+"/", true)
	if strings.Contains(string(body), ".hidden") {
		t.Errorf("hidden folders should only be suggested after typing a dot: %s", body)
	}
}

func TestScanAPIScopes(t *testing.T) {
	home := t.TempDir()
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "old.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), 0o600)
	t.Setenv("HOME", home)

	s, base := startServer(t, "") // pqinventory ui with no path
	c := client(t, s)
	for _, query := range []string{"", "?scope=common"} {
		code, body := get(t, c, base+"/api/scan"+query, true)
		var res scanResponse
		if err := json.Unmarshal(body, &res); err != nil || code != 200 {
			t.Fatalf("scan%s: status %d, %v, %s", query, code, err, body)
		}
		found := false
		for _, g := range res.Groups {
			for _, f := range g.Findings {
				found = found || f.File == "~/.ssh/old.pem"
			}
		}
		if res.Scope != "common" || res.Path != "" || !found || res.Denied == nil {
			t.Errorf("scan%s: scope %q, path %q, found ~/.ssh/old.pem: %v, denied %v", query, res.Scope, res.Path, found, res.Denied)
		}
	}

	code, body := get(t, c, base+"/api/scan?scope=everything", true)
	if code != 400 || !strings.Contains(string(body), "unknown scope") {
		t.Errorf("bad scope: status %d, body %s", code, body)
	}
	_, body = get(t, c, base+"/api/info", true)
	if !strings.Contains(string(body), `"default_path":""`) {
		t.Errorf("info without a path should have an empty default_path: %s", body)
	}
}

func TestProbeAPI(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler()) // Go's defaults: X25519MLKEM768
	t.Cleanup(tlsSrv.Close)
	addr := tlsSrv.Listener.Addr().String()

	s, base := startServer(t, ".")
	c := client(t, s)
	probeURL := func(targets string) string { return base + "/api/probe?targets=" + url.QueryEscape(targets) }

	if code, _ := get(t, c, probeURL(addr), false); code != http.StatusForbidden {
		t.Errorf("probe without X-PQInventory header: status %d, want 403", code)
	}

	// The same server twice, with a comma and a new line: probed once.
	code, body := get(t, c, probeURL(addr+",\n"+addr), true)
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	var resp probeResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Targets) != 1 || resp.Targets[0] != addr+" (TLS)" || resp.Summary.ServersProbed != 1 || len(resp.Errors) != 0 {
		t.Fatalf("got targets %q, %d probed, errors %q", resp.Targets, resp.Summary.ServersProbed, resp.Errors)
	}
	found := false
	for _, g := range resp.Groups {
		if g.Label == "X25519MLKEM768" && g.What == "TLS server" && g.Risk.String() == "ok" {
			found = true
		}
	}
	if !found {
		t.Errorf("no ok X25519MLKEM768 group in %+v", resp.Groups)
	}

	many := ""
	for i := range maxTargets + 1 {
		many += fmt.Sprintf("host%d.example.test ", i)
	}
	for targets, want := range map[string]string{
		"   ":                 "List at least one server",
		"ftp://example.test":  "unsupported scheme",
		many:                  "at most 50 servers",
		"example.test:999999": "bad port",
	} {
		code, body := get(t, c, probeURL(targets), true)
		if code != http.StatusBadRequest || !strings.Contains(string(body), want) {
			t.Errorf("targets %.40q: status %d, body %s; want 400 with %q", targets, code, body, want)
		}
	}
}
