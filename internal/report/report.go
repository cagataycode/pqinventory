// Package report prints scan results as a table or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/scan"
)

// Summary counts findings by risk.
type Summary struct {
	FilesScanned  int            `json:"files_scanned"`
	ServersProbed int            `json:"servers_probed,omitempty"`
	FilesSkipped  int            `json:"files_skipped,omitempty"` // over the size limit, not read
	Gitignored    int            `json:"gitignored,omitempty"`    // files and folders .gitignore kept out, not read
	Denied        int            `json:"denied,omitempty"`        // files and folders this account may not read
	Scope         string         `json:"scope,omitempty"`         // a general scan's scope: common, home or disk
	Locations     []string       `json:"locations,omitempty"`     // where a general scan looked
	Total         int            `json:"total"`
	ThirdParty    int            `json:"third_party"`
	Counts        map[string]int `json:"counts"`
}

// Summarize counts findings by risk.
func Summarize(res *scan.Result, fs []finding.Finding) Summary { return summarize(res, fs) }

func summarize(res *scan.Result, fs []finding.Finding) Summary {
	s := Summary{FilesScanned: res.FilesScanned, ServersProbed: res.ServersProbed, FilesSkipped: len(res.Skipped), Gitignored: len(res.Gitignored), Denied: len(res.Denied),
		Scope: res.Scope, Locations: res.Locations, Total: len(fs), Counts: map[string]int{}}
	for _, f := range fs {
		s.Counts[f.Risk.String()]++
		if f.ThirdParty {
			s.ThirdParty++
		}
	}
	return s
}

// JSON writes a machine-readable report with one entry per finding.
func JSON(w io.Writer, version string, res *scan.Result, fs []finding.Finding) error {
	if fs == nil {
		fs = []finding.Finding{}
	}
	out := struct {
		Tool       string            `json:"tool"`
		Version    string            `json:"version"`
		Summary    Summary           `json:"summary"`
		Findings   []finding.Finding `json:"findings"`
		Skipped    []string          `json:"skipped,omitempty"`    // files over the size limit, not read
		Gitignored []string          `json:"gitignored,omitempty"` // listed in .gitignore, not read; folders end in "/"
		Denied     []string          `json:"denied,omitempty"`     // no permission to read; folders end in "/"
		Errors     []string          `json:"errors,omitempty"`
	}{"pqinventory", version, summarize(res, fs), fs, res.Skipped, res.Gitignored, res.Denied, res.Errors}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// Label is a short algorithm name such as "RSA-2048" or "ECDSA P-256".
func Label(f finding.Finding) string {
	switch {
	case (f.Algorithm == "RSA" || f.Algorithm == "DSA") && f.KeyBits > 0:
		return fmt.Sprintf("%s-%d", f.Algorithm, f.KeyBits)
	case f.Curve != "":
		return f.Algorithm + " " + f.Curve
	}
	return f.Algorithm
}

// noun names what a finding is, in singular and plural.
func noun(f finding.Finding) (one, many string) {
	switch f.Context {
	case finding.ContextSSHHost:
		return "server key (known_hosts)", "server keys (known_hosts)"
	case finding.ContextCABundle:
		return "CA bundle certificate", "CA bundle certificates"
	case finding.ContextSSHLogin:
		return "SSH key", "SSH keys"
	// One name for a key and its certificate, so they group together.
	case finding.ContextSigning:
		return "code-signing key", "code-signing keys"
	case finding.ContextRootCA:
		return "root CA", "root CAs"
	case finding.ContextPublic:
		return "public root CA", "public root CAs"
	// Live servers: the label column names the key exchange or key.
	case finding.ContextTLS:
		if f.Kind == "certificate" {
			return "TLS certificate", "TLS certificates"
		}
		return "TLS server", "TLS servers"
	case finding.ContextSSH:
		if f.Kind == "ssh-host-key" {
			return "SSH host key", "SSH host keys"
		}
		return "SSH server", "SSH servers"
	}
	prefix := ""
	if f.Context == finding.ContextTest {
		prefix = "test "
	}
	switch f.Kind {
	case "certificate":
		return prefix + "certificate", prefix + "certificates"
	case "certificate-request":
		return prefix + "certificate request", prefix + "certificate requests"
	case "private-key":
		return prefix + "private key", prefix + "private keys"
	case "public-key":
		return prefix + "public key", prefix + "public keys"
	case "keystore": // the part of a keystore pqinventory couldn't read
		return prefix + "locked keystore", prefix + "locked keystores"
	}
	return prefix + f.Kind, prefix + f.Kind
}

// Group is findings that share a risk, algorithm, kind and advice. The same
// key found in several files (id_rsa and id_rsa.pub) counts as one key.
type Group struct {
	Risk     finding.Risk
	Label    string
	Reason   string
	Fix      string
	Findings []finding.Finding
	Keys     int
}

// What describes the group, e.g. "SSH key" or "8 server keys (known_hosts)".
func (g Group) What() string {
	one, many := noun(g.Findings[0])
	if g.Keys == 1 {
		return one
	}
	return fmt.Sprintf("%d %s", g.Keys, many)
}

// GroupFindings groups findings, keeping their order (riskiest first).
// Low-risk third-party findings with the same advice share one group
// whatever their algorithm, since there's nothing to do about them anyway.
func GroupFindings(fs []finding.Finding) []Group {
	var groups []Group
	index := map[string]int{}
	seen := map[string]bool{} // group key + fingerprint
	for _, f := range fs {
		one, _ := noun(f)
		label := Label(f)
		if f.ThirdParty && f.Risk <= finding.Low {
			label = "mixed"
		}
		key := strings.Join([]string{f.Risk.String(), label, one, f.Reason, f.Fix}, "\x00")
		i, ok := index[key]
		if !ok {
			i = len(groups)
			index[key] = i
			groups = append(groups, Group{Risk: f.Risk, Label: label, Reason: f.Reason, Fix: f.Fix})
		}
		g := &groups[i]
		g.Findings = append(g.Findings, f)
		if f.Fingerprint == "" || !seen[key+f.Fingerprint] {
			g.Keys++
			seen[key+f.Fingerprint] = true
		}
	}
	for i := range groups {
		if groups[i].Label == "mixed" {
			groups[i].Label = mixLabel(groups[i].Findings)
		}
	}
	return groups
}

// GroupJSON is a group as the web UI receives it.
type GroupJSON struct {
	Risk       finding.Risk      `json:"risk"`
	Label      string            `json:"label"`
	What       string            `json:"what"`
	Mix        string            `json:"mix,omitempty"` // only for mixed groups
	Reason     string            `json:"reason"`
	Fix        string            `json:"fix,omitempty"`
	Keys       int               `json:"keys"`
	ThirdParty bool              `json:"third_party"`
	Locations  string            `json:"locations"` // short form, as in the table
	Findings   []finding.Finding `json:"findings"`
}

// Groups returns the same groups the table shows, ready for JSON.
func Groups(fs []finding.Finding) []GroupJSON {
	out := []GroupJSON{}
	for _, g := range GroupFindings(fs) {
		third := true
		for _, f := range g.Findings {
			third = third && f.ThirdParty
		}
		gj := GroupJSON{Risk: g.Risk, Label: g.Label, What: g.What(), Reason: g.Reason, Fix: g.Fix,
			Keys: g.Keys, ThirdParty: third, Locations: locations(g.Findings, 3), Findings: g.Findings}
		if g.Label == "mixed" {
			gj.Mix = g.Mix()
		}
		out = append(out, gj)
	}
	return out
}

// mixLabel names the algorithms in a mixed group: one name if they're all
// the same, else "mixed".
func mixLabel(fs []finding.Finding) string {
	first := Label(fs[0])
	for _, f := range fs[1:] {
		if Label(f) != first {
			return "mixed"
		}
	}
	return first
}

// Mix counts algorithms in a group, most common first: "ECDSA P-256 ×7, Ed25519 ×6".
func (g Group) Mix() string {
	counts := map[string]int{}
	var order []string
	for _, f := range g.Findings {
		l := Label(f)
		if counts[l] == 0 {
			order = append(order, l)
		}
		counts[l]++
	}
	sort.SliceStable(order, func(i, j int) bool { return counts[order[i]] > counts[order[j]] })
	parts := make([]string, len(order))
	for i, l := range order {
		parts[i] = fmt.Sprintf("%s ×%d", l, counts[l])
	}
	return strings.Join(parts, ", ")
}

// locations lists where a group's findings are: "id_rsa, id_rsa.pub" or
// "known_hosts:1,6,9". max > 0 limits how many files are named.
func locations(fs []finding.Finding, max int) string {
	var files []string
	lines := map[string][]int{}
	for _, f := range fs {
		if _, ok := lines[f.File]; !ok {
			files = append(files, f.File)
		}
		lines[f.File] = append(lines[f.File], f.Line)
	}
	var parts []string
	for i, file := range files {
		if max > 0 && i == max {
			parts = append(parts, fmt.Sprintf("+%d more", len(files)-max))
			break
		}
		ls := lines[file]
		if slices.Max(ls) == 0 { // a binary file (DER, keystore): no lines to show
			if max > 0 && len(ls) > maxRanges {
				parts = append(parts, fmt.Sprintf("%s (%d entries)", file, len(ls)))
			} else {
				parts = append(parts, file)
			}
			continue
		}
		if len(ls) == 1 && ls[0] <= 1 {
			parts = append(parts, file)
			continue
		}
		r := lineRanges(ls)
		// Scattered lines (a CA bundle's certificates) make a long list that
		// says nothing; a contiguous block (known_hosts:1-20) stays short.
		if max > 0 && strings.Count(r, ",")+1 > maxRanges {
			parts = append(parts, fmt.Sprintf("%s (%d entries)", file, len(slices.Compact(slices.Sorted(slices.Values(ls))))))
			continue
		}
		parts = append(parts, file+":"+r)
	}
	return strings.Join(parts, ", ")
}

// maxRanges is how many line ranges the compact table shows for one file
// before it gives the count instead.
const maxRanges = 4

// lineRanges writes sorted line numbers compactly: "1-5,9,12-14".
func lineRanges(ls []int) string {
	ls = slices.Compact(slices.Sorted(slices.Values(ls)))
	var out []string
	for i := 0; i < len(ls); {
		j := i
		for j+1 < len(ls) && ls[j+1] == ls[j]+1 {
			j++
		}
		switch {
		case j-i >= 2:
			out = append(out, fmt.Sprintf("%d-%d", ls[i], ls[j]))
		case j > i:
			out = append(out, strconv.Itoa(ls[i]), strconv.Itoa(ls[j]))
		default:
			out = append(out, strconv.Itoa(ls[i]))
		}
		i = j + 1
	}
	return strings.Join(out, ",")
}

// Options control the table.
type Options struct {
	Color   bool
	Verbose bool // reasons, fingerprints and every location
}

var colors = map[finding.Risk]string{
	finding.Critical: "\x1b[1;31m",
	finding.High:     "\x1b[31m",
	finding.Medium:   "\x1b[33m",
	finding.Low:      "\x1b[36m",
	finding.OK:       "\x1b[32m",
}

const indent = "          " // lines up under the algorithm column

// Table writes a human-readable, grouped report.
func Table(w io.Writer, res *scan.Result, fs []finding.Finding, opt Options) {
	groups := GroupFindings(fs)
	maxFiles := 3
	if opt.Verbose {
		maxFiles = 0
	}
	for i, g := range groups {
		if i > 0 && g.Risk < finding.Medium && groups[i-1].Risk >= finding.Medium {
			fmt.Fprintln(w, "-- For information (low / ok) --")
			fmt.Fprintln(w)
		}
		risk := fmt.Sprintf("%-8s", strings.ToUpper(g.Risk.String()))
		if opt.Color {
			risk = colors[g.Risk] + risk + "\x1b[0m"
		}
		fmt.Fprintf(w, "%s  %-17s %-30s %s\n", risk, g.Label, g.What(), locations(g.Findings, maxFiles))
		if g.Label == "mixed" {
			fmt.Fprintf(w, "%s%s\n", indent, g.Mix())
		}

		if opt.Verbose {
			fmt.Fprintf(w, "%s%s\n", indent, g.Reason)
			if g.Fix != "" {
				fmt.Fprintf(w, "%sFix: %s\n", indent, g.Fix)
			}
			for _, f := range g.Findings {
				fmt.Fprintf(w, "%s- %s\n", indent, describeOne(f))
			}
		} else if g.Fix != "" {
			fmt.Fprintf(w, "%sFix: %s\n", indent, g.Fix)
		} else {
			fmt.Fprintf(w, "%s%s\n", indent, g.Reason)
		}
		fmt.Fprintln(w)
	}

	s := summarize(res, fs)
	scanned := "Scanned " + plural(s.FilesScanned, "file", "files")
	if where, ok := scopeWhere[s.Scope]; ok {
		scanned += " " + where
	}
	if s.ServersProbed > 0 {
		scanned = "Probed " + plural(s.ServersProbed, "server", "servers")
	}
	if s.Total == 0 {
		fmt.Fprintf(w, "%s: no findings.\n", scanned)
		looked(w, res, opt)
		skipped(w, res, opt)
		gitignored(w, res, opt)
		denied(w, res, opt)
		return
	}
	var parts []string
	for r := finding.Critical; r >= finding.OK; r-- {
		if n := s.Counts[r.String()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, r))
		}
	}
	fmt.Fprintf(w, "%s: %s in %s (%s).\n", scanned,
		plural(s.Total, "finding", "findings"), plural(len(groups), "group", "groups"), strings.Join(parts, ", "))
	if s.ThirdParty > 0 {
		fmt.Fprintf(w, "%s someone else's (server keys, CA bundles, public root CAs): you can't migrate %s yourself.\n",
			plural(s.ThirdParty, "finding is", "findings are"), map[bool]string{true: "it", false: "them"}[s.ThirdParty == 1])
	}
	looked(w, res, opt)
	skipped(w, res, opt)
	gitignored(w, res, opt)
	denied(w, res, opt)
	if !opt.Verbose {
		fmt.Fprintln(w, "Run with --verbose for reasons, fingerprints and every location.")
	}
}

// skipped says which files were too big to read, so an empty report isn't
// mistaken for a clean one.
func skipped(w io.Writer, res *scan.Result, opt Options) {
	if len(res.Skipped) == 0 {
		return
	}
	n := plural(len(res.Skipped), "file", "files")
	if !opt.Verbose {
		fmt.Fprintf(w, "Didn't read %s over %s (--verbose lists them, --max-size reads them).\n", n, Size(res.MaxFileSize))
		return
	}
	fmt.Fprintf(w, "Didn't read %s over %s (--max-size reads them):\n", n, Size(res.MaxFileSize))
	for _, f := range res.Skipped {
		fmt.Fprintf(w, "  %s\n", f)
	}
}

// scopeWhere finishes "Scanned 52 files ..." for a general scan.
var scopeWhere = map[string]string{
	"common": "in the usual key locations",
	"home":   "in your home folder and the usual key locations",
	"disk":   "on the whole disk",
}

// looked says where a general scan looked, and how to look further.
func looked(w io.Writer, res *scan.Result, opt Options) {
	switch res.Scope {
	case "common":
		if len(res.Locations) == 0 {
			fmt.Fprintln(w, "None of the usual key locations exist here.")
		} else {
			fmt.Fprintf(w, "Looked in %s.\n", strings.Join(res.Locations, ", "))
		}
		fmt.Fprintln(w, "--scope home or --scope disk looks further; give a path to scan one folder.")
	case "home":
		if opt.Verbose {
			fmt.Fprintf(w, "Looked in %s.\n", strings.Join(res.Locations, ", "))
		}
		fmt.Fprintln(w, "Left out ~/Library and package caches; --scope disk looks further.")
	case "disk":
		if opt.Verbose {
			fmt.Fprintf(w, "Looked in %s.\n", strings.Join(res.Locations, ", "))
		}
		fmt.Fprintln(w, "Left out other mounted disks, system views such as /dev, and package caches.")
	}
}

// denied says what this account wasn't allowed to read.
func denied(w io.Writer, res *scan.Result, opt Options) {
	if len(res.Denied) == 0 {
		return
	}
	n := pathCount(res.Denied)
	if !opt.Verbose {
		fmt.Fprintf(w, "Couldn't read %s: no permission (--verbose lists them).\n", n)
		return
	}
	fmt.Fprintf(w, "Couldn't read %s: no permission.\n", n)
	for _, p := range res.Denied {
		fmt.Fprintf(w, "  %s\n", p)
	}
}

// gitignored says what .gitignore kept out of the scan. Secrets such as .env
// files are usually gitignored, so a clean report may not mean a clean folder.
func gitignored(w io.Writer, res *scan.Result, opt Options) {
	if len(res.Gitignored) == 0 {
		return
	}
	n, them := pathCount(res.Gitignored), "them"
	if len(res.Gitignored) == 1 {
		them = "it"
	}
	if !opt.Verbose {
		fmt.Fprintf(w, "Didn't read %s listed in .gitignore, where secrets are often kept (--verbose lists %s, --no-gitignore reads %s).\n", n, them, them)
		return
	}
	fmt.Fprintf(w, "Didn't read %s listed in .gitignore (--no-gitignore reads %s):\n", n, them)
	for _, p := range res.Gitignored {
		fmt.Fprintf(w, "  %s\n", p)
	}
}

// pathCount says "2 files and 1 folder" for paths whose folders end in "/".
func pathCount(paths []string) string {
	dirs := 0
	for _, p := range paths {
		if strings.HasSuffix(p, "/") {
			dirs++
		}
	}
	files := len(paths) - dirs
	switch {
	case dirs == 0:
		return plural(files, "file", "files")
	case files == 0:
		return plural(dirs, "folder", "folders")
	}
	return plural(files, "file", "files") + " and " + plural(dirs, "folder", "folders")
}

// Size formats a byte count the way --max-size takes it: "2 MiB".
func Size(n int64) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	if n >= 1<<10 && n%(1<<10) == 0 {
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// describeOne is one finding's line in verbose mode.
func describeOne(f finding.Finding) string {
	loc := f.File
	if f.Line > 1 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	parts := []string{loc}
	if f.Fingerprint != "" {
		parts = append(parts, f.Fingerprint)
	}
	if f.Detail != "" {
		parts = append(parts, f.Detail)
	}
	parts = append(parts, f.Notes...)
	return strings.Join(parts, "  ·  ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return Count(n) + " " + many
}

// Count writes a number with thousands separators: 1234567 is "1,234,567".
func Count(n int) string {
	if n < 0 {
		return "-" + Count(-n)
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
