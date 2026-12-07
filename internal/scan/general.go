package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// A general scan looks at this computer rather than one folder. Its scope
// says how far it goes.

// Scope is how much of this computer a general scan covers.
type Scope int

const (
	ScopeCommon Scope = iota // the places keys and certificates usually live
	ScopeHome                // those, plus everything in the home folder
	ScopeDisk                // everything this account can read
)

var scopeNames = [...]string{"common", "home", "disk"}

func (s Scope) String() string { return scopeNames[s] }

// ParseScope reads "common", "home" or "disk".
func ParseScope(s string) (Scope, error) {
	for i, n := range scopeNames {
		if strings.EqualFold(strings.TrimSpace(s), n) {
			return Scope(i), nil
		}
	}
	return 0, fmt.Errorf("unknown scope %q (want one of: common, home, disk)", s)
}

// commonLocations are where keys and certificates usually live on macOS,
// Linux and Windows. "~" is the home folder and "*" matches as in a shell.
// The ones that don't exist on this computer are left out.
var commonLocations = []string{
	// SSH: your keys and known_hosts, and this computer's host keys
	"~/.ssh", "/etc/ssh", "C:/ProgramData/ssh",
	// The system's trust store and TLS certificates
	"/etc/ssl", "/etc/pki", "/etc/ca-certificates", "/usr/local/share/ca-certificates",
	"/opt/homebrew/etc/openssl@3", "/opt/homebrew/etc/ca-certificates",
	"/usr/local/etc/openssl@3", "/usr/local/etc/openssl@1.1",
	// Servers: Let's Encrypt, web servers, VPNs, Kubernetes
	"/etc/letsencrypt", "/etc/nginx", "/etc/apache2", "/etc/httpd",
	"/etc/openvpn", "/etc/ipsec.d", "/etc/kubernetes/pki",
	// Developer tools
	"~/.docker", "~/.kube", "~/.minikube", "~/.android", "~/.config/gcloud",
	"~/.local/share/mkcert", "~/Library/Application Support/mkcert", "~/AppData/Local/mkcert",
	// Java's trust store, a keystore called cacerts
	"/Library/Java/JavaVirtualMachines/*/Contents/Home/lib/security/cacerts",
	"/usr/lib/jvm/*/lib/security/cacerts",
}

// homeSkips are folders in the home folder that a home or disk scan leaves
// out: package caches and the trash hold other people's code, full of their
// test keys, which would drown out your own.
var homeSkips = []string{
	"~/.cache", "~/.npm", "~/.pnpm-store", "~/.yarn/cache", "~/.bun/install/cache",
	"~/go/pkg/mod", "~/.cargo/registry", "~/.cargo/git", "~/.rustup",
	"~/.gradle/caches", "~/.m2/repository", "~/.ivy2/cache", "~/.nuget/packages",
	"~/.pyenv/versions", "~/.nvm/versions", "~/.rbenv/versions", "~/.gem",
	"~/.vscode/extensions", "~/.vscode-server", "~/.cursor/extensions",
	"~/.Trash", "~/.local/share/Trash", "~/Library/Caches",
}

// homeOnlySkips are also left out of a home scan, which is for your own
// files rather than app data. A disk scan reads them.
var homeOnlySkips = []string{"~/Library", "~/AppData"}

// diskSkips are system folders a disk scan leaves out: views of the kernel
// and devices, other mounted disks, and macOS's second view of the same disk.
var diskSkips = []string{
	"/proc", "/sys", "/dev", "/run", "/snap",
	"/System/Volumes", "/Volumes", "/Network", "/net", "/cores",
	"/private/var/vm", "/private/var/folders",
}

// location is one place a general scan reads.
type location struct {
	path string          // absolute
	skip map[string]bool // folders under it to leave out
}

// plan lists the places a scope covers. A home or disk scan walks one big
// folder first; the common locations follow, and are skipped later if that
// walk already covered them.
func plan(scope Scope, home string) []location {
	expand := func(p string) string {
		if p == "~" || strings.HasPrefix(p, "~/") {
			if home == "" {
				return ""
			}
			return filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(p, "~")))
		}
		return filepath.FromSlash(p)
	}
	skips := func(lists ...[]string) map[string]bool {
		m := map[string]bool{}
		for _, list := range lists {
			for _, p := range list {
				if e := expand(p); e != "" {
					m[e] = true
				}
			}
		}
		return m
	}

	var out []location
	switch scope {
	case ScopeHome:
		if home != "" {
			out = append(out, location{path: home, skip: skips(homeSkips, homeOnlySkips)})
		}
	case ScopeDisk:
		root := "/"
		if runtime.GOOS == "windows" {
			root = os.Getenv("SystemDrive") + `\`
			if root == `\` {
				root = `C:\`
			}
		}
		out = append(out, location{path: root, skip: skips(diskSkips, homeSkips)})
	}

	common := append([]string{}, commonLocations...)
	if java := os.Getenv("JAVA_HOME"); java != "" {
		common = append(common, filepath.Join(java, "lib", "security", "cacerts"))
	}
	for _, p := range common {
		e := expand(p)
		if !filepath.IsAbs(e) { // a path for another OS, or no home folder
			continue
		}
		if strings.Contains(e, "*") {
			matches, _ := filepath.Glob(e)
			for _, m := range matches {
				out = append(out, location{path: m})
			}
			continue
		}
		out = append(out, location{path: e})
	}
	return out
}

// RunGeneral scans this computer: the places keys and certificates usually
// live, and with a wider scope the home folder or the whole disk as well.
// Paths in the home folder are shown as "~/...". It doesn't use .gitignore:
// this is an audit of the machine, and secrets are often gitignored.
func RunGeneral(scope Scope, opts Options) (*Result, error) {
	home, _ := os.UserHomeDir()
	return runGeneral(plan(scope, home), scope, home, opts)
}

func runGeneral(locs []location, scope Scope, home string, opts Options) (*Result, error) {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	res := &Result{MaxFileSize: opts.MaxFileSize, Scope: scope.String()}
	show := func(p string) string { return displayPath(p, home) }

	type walked struct {
		path string   // where the walk started, links resolved
		skip []string // folders it left out, links resolved
	}
	var done []walked
	covered := func(p string) bool {
		for _, w := range done {
			if within(p, w.path) && !withinAny(p, w.skip) {
				return true
			}
		}
		return false
	}

	for _, loc := range locs {
		if opts.Context != nil {
			if err := opts.Context.Err(); err != nil {
				return nil, err
			}
		}
		info, err := os.Stat(loc.path)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				res.Denied = append(res.Denied, show(loc.path))
			}
			continue // not on this computer
		}
		resolved, err := filepath.EvalSymlinks(loc.path)
		if err != nil {
			resolved = loc.path
		}
		if covered(resolved) {
			continue
		}
		res.Locations = append(res.Locations, show(loc.path))

		if !info.IsDir() {
			scanFile(loc.path, show(loc.path), opts, res)
			continue
		}
		// Walk where a link points (macOS's /etc is /private/etc), but name
		// files by the path people know. The folders to leave out move with
		// it, or a linked home folder would keep its caches.
		name, skip := show, loc.skip
		if resolved != loc.path {
			name = func(p string) string { return show(loc.path + strings.TrimPrefix(p, resolved)) }
			skip = map[string]bool{}
			for s := range loc.skip {
				if rel, err := filepath.Rel(loc.path, s); err == nil && within(s, loc.path) {
					s = filepath.Join(resolved, rel)
				}
				skip[s] = true
			}
		}
		if err := walk(resolved, name, skip, nil, opts, res); err != nil {
			if opts.Context != nil && opts.Context.Err() != nil {
				return nil, err
			}
			res.Errors = append(res.Errors, err.Error())
		}
		w := walked{path: resolved}
		for s := range skip {
			if r, err := filepath.EvalSymlinks(s); err == nil {
				s = r
			}
			w.skip = append(w.skip, s)
		}
		done = append(done, w)
	}
	finish(res)
	return res, nil
}

// displayPath shows a path with the home folder as "~" and forward slashes.
func displayPath(p, home string) string {
	if home != "" && within(p, home) {
		rel, _ := filepath.Rel(home, p)
		if rel == "." {
			return "~"
		}
		return "~/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(p)
}

// within reports whether p is dir or inside it.
func within(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func withinAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if within(p, d) {
			return true
		}
	}
	return false
}
