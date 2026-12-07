// Package ui serves pqinventory's web interface on localhost.
//
// The page can scan any folder on this machine and connect to servers you
// list, so the server only answers the browser tab it opened:
//   - it listens on 127.0.0.1 only;
//   - it rejects requests whose Host isn't 127.0.0.1 or localhost (DNS rebinding);
//   - the first page load must carry a random token (printed in the terminal and
//     put in the URL it opens), which it swaps for an HttpOnly, SameSite=Strict cookie;
//   - API calls also need an X-PQInventory header, which cross-site pages can't send
//     without a CORS preflight that this server never approves.
package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/cagataycode/pqinventory/internal/probe"
	"github.com/cagataycode/pqinventory/internal/report"
	"github.com/cagataycode/pqinventory/internal/scan"
)

//go:embed web
var webFiles embed.FS

const cookieName = "pqinventory_token"

// Options configure the server.
type Options struct {
	Addr        string // listen address; default 127.0.0.1:0 (a free port)
	DefaultPath string // folder scanned when the page opens; "" means the general scan
	Version     string
}

// Server is a running UI server.
type Server struct {
	token       string
	version     string
	defaultPath string
	home        string
	ln          net.Listener
	http        *http.Server
}

// New listens on the address and prepares the server.
func New(opts Options) (*Server, error) {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(opts.Addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("refusing to listen on %s: the UI only serves this machine (use 127.0.0.1)", host)
	}
	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return nil, err
	}
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		ln.Close()
		return nil, err
	}
	home, _ := os.UserHomeDir()
	s := &Server{
		token:       hex.EncodeToString(tok),
		version:     opts.Version,
		defaultPath: opts.DefaultPath,
		home:        home,
		ln:          ln,
	}
	s.http = &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	return s, nil
}

// URL is the link to open, including the token.
func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/?token=%s", s.ln.Addr(), s.token)
}

// Serve blocks until the server stops.
func (s *Server) Serve() error {
	if err := s.http.Serve(s.ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Close stops the server.
func (s *Server) Close() error { return s.http.Close() }

// Handler is the whole site, with its guards.
func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(webFiles, "web")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/info", s.api(s.handleInfo))
	mux.HandleFunc("GET /api/scan", s.api(s.handleScan))
	mux.HandleFunc("GET /api/dirs", s.api(s.handleDirs))
	mux.HandleFunc("GET /api/probe", s.api(s.handleProbe))
	mux.Handle("GET /", s.page(http.FileServerFS(static)))
	return s.guard(mux)
}

// guard checks the Host header and sets security headers on every response.
func (s *Server) guard(next http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(s.ln.Addr().String())
	allowed := map[string]bool{"127.0.0.1:" + port: true, "localhost:" + port: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[r.Host] {
			http.Error(w, "pqinventory UI: unexpected host", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) == 1
}

// page swaps a valid ?token= for the cookie, and refuses pages without either.
// The stylesheet and icon are public so the refusal page can use them.
func (s *Server) page(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("token"); q != "" {
			if subtle.ConstantTimeCompare([]byte(q), []byte(s.token)) != 1 {
				s.refuse(w)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther) // drop the token from the address bar
			return
		}
		if r.URL.Path == "/style.css" || r.URL.Path == "/favicon.svg" || s.authed(r) {
			next.ServeHTTP(w, r)
			return
		}
		s.refuse(w)
	})
}

func (s *Server) refuse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><meta name="color-scheme" content="light dark">
<title>pqinventory</title><link rel="stylesheet" href="/style.css">
<main class="refused"><h1>Open the link from your terminal</h1>
<p>For safety, this page only works from the link <code>pqinventory ui</code> printed. It contains a random token
that's new each time <code>pqinventory ui</code> starts. Restart <code>pqinventory ui</code> if you've lost it.</p></main>`)
}

// api requires the cookie and the X-PQInventory header.
func (s *Server) api(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authed(r) || r.Header.Get("X-PQInventory") != "1" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "not allowed"})
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// expand resolves "~" and makes the path absolute.
func (s *Server) expand(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "~" || strings.HasPrefix(p, "~/") {
		if s.home == "" {
			return "", errors.New("can't find your home folder")
		}
		p = filepath.Join(s.home, strings.TrimPrefix(p, "~"))
	}
	return filepath.Abs(p)
}

// display shortens the home folder to "~".
func (s *Server) display(p string) string {
	if s.home != "" && (p == s.home || strings.HasPrefix(p, s.home+string(filepath.Separator))) {
		return "~" + strings.TrimPrefix(p, s.home)
	}
	return p
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	def := s.defaultPath
	if def != "" {
		if abs, err := s.expand(def); err == nil {
			def = s.display(abs)
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"version": s.version, "default_path": def})
}

type scanResponse struct {
	Path    string             `json:"path"`  // the folder scanned; "" for a general scan
	Scope   string             `json:"scope"` // a general scan's scope; "" for a folder
	Summary report.Summary     `json:"summary"`
	Groups  []report.GroupJSON `json:"groups"`
	// The lists of what wasn't read stop at maxListed; Summary has the counts.
	Skipped    []string `json:"skipped"`    // files over the size limit, not read
	Gitignored []string `json:"gitignored"` // listed in .gitignore, not read; folders end in "/"
	Denied     []string `json:"denied"`     // no permission to read; folders end in "/"
	MaxSize    string   `json:"max_size"`   // the size limit, e.g. "2 MiB"
	Errors     []string `json:"errors"`
	Duration   float64  `json:"duration_ms"`
}

// maxListed caps each list of unread files in a response. A disk scan can
// skip tens of thousands; the summary still has the full counts.
const maxListed = 500

// listed returns at most maxListed entries, and never nil, for the page.
func listed(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list[:min(len(list), maxListed)]
}

// handleScan scans a folder (path=) or this computer (scope=common, home or
// disk). With neither, it scans the folder pqinventory ui was given, if any,
// else the usual key locations.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	raw := strings.TrimSpace(q.Get("path"))
	scopeName := q.Get("scope")
	if raw == "" && scopeName == "" {
		raw = s.defaultPath
	}
	opts := scan.Options{UseGitignore: q.Get("gitignore") != "0", Context: r.Context()}
	start := time.Now()
	var res *scan.Result
	var shown string
	if raw != "" {
		p, err := s.expand(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		shown = s.display(p)
		if res, err = scan.Run(p, opts); err != nil {
			if r.Context().Err() != nil {
				return // the page cancelled the scan
			}
			msg := err.Error()
			if errors.Is(err, fs.ErrNotExist) {
				msg = "no such file or folder: " + shown
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
			return
		}
	} else {
		scope := scan.ScopeCommon
		if scopeName != "" {
			var err error
			if scope, err = scan.ParseScope(scopeName); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		var err error
		if res, err = scan.RunGeneral(scope, opts); err != nil {
			if r.Context().Err() != nil {
				return // the page cancelled the scan
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	errs := res.Errors
	if errs == nil {
		errs = []string{}
	}
	writeJSON(w, http.StatusOK, scanResponse{
		Path:       shown,
		Scope:      res.Scope,
		Summary:    report.Summarize(res, res.Findings),
		Groups:     report.Groups(res.Findings),
		Skipped:    listed(res.Skipped),
		Gitignored: listed(res.Gitignored),
		Denied:     listed(res.Denied),
		MaxSize:    report.Size(res.MaxFileSize),
		Errors:     errs,
		Duration:   float64(time.Since(start).Microseconds()) / 1000,
	})
}

// maxTargets limits one probe, so a pasted list can't open hundreds of connections.
const maxTargets = 50

type probeResponse struct {
	Targets  []string           `json:"targets"`
	Summary  report.Summary     `json:"summary"`
	Groups   []report.GroupJSON `json:"groups"`
	Errors   []string           `json:"errors"`
	Duration float64            `json:"duration_ms"`
}

// handleProbe checks live servers. targets is separated by spaces, commas or
// new lines; the page's Cancel aborts the request, which hangs up on them.
func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	fields := strings.FieldsFunc(r.URL.Query().Get("targets"), func(c rune) bool { return unicode.IsSpace(c) || c == ',' })
	if len(fields) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "List at least one server."})
		return
	}
	var targets []probe.Target
	seen := map[probe.Target]bool{}
	for _, f := range fields {
		t, err := probe.ParseTarget(f)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}
	if len(targets) > maxTargets {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("Probe at most %d servers at once (got %d).", maxTargets, len(targets))})
		return
	}

	start := time.Now()
	res := probe.Run(targets, probe.Options{Context: r.Context()})
	if r.Context().Err() != nil {
		return // the page cancelled the probe
	}
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.String()
	}
	errs := res.Errors
	if errs == nil {
		errs = []string{}
	}
	writeJSON(w, http.StatusOK, probeResponse{
		Targets:  names,
		Summary:  report.Summarize(res, res.Findings),
		Groups:   report.Groups(res.Findings),
		Errors:   errs,
		Duration: float64(time.Since(start).Microseconds()) / 1000,
	})
}

// handleDirs suggests folders for the path box: subfolders of the typed
// folder whose names start with what's typed after the last slash.
func (s *Server) handleDirs(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	cut := strings.LastIndex(prefix, "/")
	typedDir, partial := prefix[:cut+1], prefix[cut+1:]
	if typedDir == "" {
		typedDir = "./"
	}
	dir, err := s.expand(typedDir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string][]string{"dirs": {}})
		return
	}
	entries, _ := os.ReadDir(dir)
	dirs := []string{}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !strings.HasPrefix(strings.ToLower(name), strings.ToLower(partial)) {
			continue
		}
		if strings.HasPrefix(name, ".") && !strings.HasPrefix(partial, ".") {
			continue // hidden folders only when asked for
		}
		dirs = append(dirs, prefix[:cut+1]+name+"/")
		if len(dirs) == 50 {
			break
		}
	}
	sort.Strings(dirs)
	writeJSON(w, http.StatusOK, map[string][]string{"dirs": dirs})
}
