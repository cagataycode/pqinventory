package scan

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ignorer supports the common subset of .gitignore: globs, directory-only
// patterns ("build/"), anchored patterns ("/dist") and "**/" prefixes.
// It reads only the root .gitignore; negations ("!keep.me") are ignored.
type ignorer struct{ rules []ignoreRule }

type ignoreRule struct {
	pattern  string
	dirOnly  bool
	anchored bool
}

func loadGitignore(root string) *ignorer {
	data, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		return nil
	}
	ig := &ignorer{}
	for _, line := range strings.Split(string(data), "\n") {
		p := strings.TrimSpace(line)
		if p == "" || strings.HasPrefix(p, "#") || strings.HasPrefix(p, "!") {
			continue
		}
		r := ignoreRule{}
		if strings.HasSuffix(p, "/") {
			r.dirOnly = true
			p = strings.TrimSuffix(p, "/")
		}
		p = strings.TrimPrefix(p, "**/")
		if strings.HasPrefix(p, "/") || strings.Contains(p, "/") {
			r.anchored = true
			p = strings.TrimPrefix(p, "/")
		}
		if p == "" {
			continue
		}
		r.pattern = p
		ig.rules = append(ig.rules, r)
	}
	return ig
}

// match reports whether rel (slash-separated, relative to the root) is ignored.
func (ig *ignorer) match(rel string, isDir bool) bool {
	if ig == nil {
		return false
	}
	for _, r := range ig.rules {
		if r.dirOnly && !isDir {
			continue
		}
		target := path.Base(rel)
		if r.anchored {
			target = rel
		}
		if ok, _ := path.Match(r.pattern, target); ok {
			return true
		}
	}
	return false
}
