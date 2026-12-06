// Package scan walks a directory and finds keys and certificates.
package scan

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pqaudit/internal/finding"
)

// Options control a scan.
type Options struct {
	UseGitignore bool            // skip paths matched by the root .gitignore
	MaxFileSize  int64           // bytes; larger files are skipped (default DefaultMaxFileSize)
	Context      context.Context // optional; cancelling it stops the scan
}

// DefaultMaxFileSize is the largest file read unless Options say otherwise.
// Keys and certificates are small; bigger files are mostly media and builds.
const DefaultMaxFileSize = 2 << 20

// Result is everything a scan found.
type Result struct {
	Findings      []finding.Finding
	FilesScanned  int
	ServersProbed int      // set by pqaudit probe instead of FilesScanned
	Skipped       []string // files over the size limit, which weren't read
	Gitignored    []string // paths the root .gitignore kept out; folders end in "/"
	MaxFileSize   int64    // the limit used
	Errors        []string
}

// skipDirs are never worth scanning.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true,
	"node_modules": true, ".venv": true, "venv": true, "__pycache__": true,
	".idea": true, ".gradle": true, ".terraform": true,
}

// Run scans root, which may be a directory or a single file.
func Run(root string, opts Options) (*Result, error) {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	res := &Result{MaxFileSize: opts.MaxFileSize}
	if !info.IsDir() {
		scanFile(root, root, opts, res)
		linkKeys(res.Findings)
		sortFindings(res.Findings)
		return res, nil
	}

	var ign *ignorer
	if opts.UseGitignore {
		ign = loadGitignore(root)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if opts.Context != nil {
			if cerr := opts.Context.Err(); cerr != nil {
				return cerr
			}
		}
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		// Folders that are always skipped don't count as gitignored:
		// --no-gitignore wouldn't read them either.
		if d.IsDir() {
			if skipDirs[d.Name()] || isVirtualenv(path) {
				return fs.SkipDir
			}
			if ign.match(rel, true) {
				res.Gitignored = append(res.Gitignored, rel+"/")
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if ign.match(rel, false) {
			res.Gitignored = append(res.Gitignored, rel)
			return nil
		}
		scanFile(path, rel, opts, res)
		return nil
	})
	linkKeys(res.Findings)
	sortFindings(res.Findings)
	return res, err
}

// isVirtualenv spots Python virtualenvs under any name (venv, env, base, ...).
// Their third-party packages bundle CA certificates and test keys that would
// drown out the project's own findings.
func isVirtualenv(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "pyvenv.cfg"))
	return err == nil
}

func scanFile(path, name string, opts Options, res *Result) {
	info, err := os.Stat(path)
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		return
	}
	if info.Size() > opts.MaxFileSize {
		res.Skipped = append(res.Skipped, name)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", name, err))
		return
	}
	res.FilesScanned++
	res.Findings = append(res.Findings, scanBytes(name, data)...)
}

func scanBytes(name string, data []byte) []finding.Finding {
	base := filepath.Base(name)
	var out []finding.Finding
	if bytes.Contains(data, []byte(beginMarker)) {
		out = append(out, scanPEM(data)...)
	}
	if isSSHKeyFile(base) {
		out = append(out, scanSSHPublic(data)...)
	}
	if len(out) == 0 {
		if ks, ok := scanKeystore(base, data); ok {
			out = ks
		} else if derExts[strings.ToLower(filepath.Ext(base))] {
			if f, ok := scanDER(data); ok {
				out = append(out, f)
			}
		}
	}
	for i := range out {
		out[i].File = name
	}
	applyContext(name, out)
	return out
}

// sortFindings puts the riskiest first, then orders by file and line.
func sortFindings(fs []finding.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
}
