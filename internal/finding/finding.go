// Package finding defines what pqinventory reports.
package finding

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Risk is how urgently a finding needs attention.
type Risk int

const (
	OK Risk = iota
	Low
	Medium
	High
	Critical
)

var riskNames = [...]string{"ok", "low", "medium", "high", "critical"}

func (r Risk) String() string {
	if r < OK || r > Critical {
		return "unknown"
	}
	return riskNames[r]
}

func (r Risk) MarshalJSON() ([]byte, error) { return json.Marshal(r.String()) }

func (r *Risk) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := ParseRisk(s)
	*r = v
	return err
}

// ParseRisk turns "high", "HIGH" and so on into a Risk.
func ParseRisk(s string) (Risk, error) {
	for i, n := range riskNames {
		if strings.EqualFold(s, n) {
			return Risk(i), nil
		}
	}
	return OK, fmt.Errorf("unknown risk level %q (want one of: %s)", s, strings.Join(riskNames[:], ", "))
}

// Contexts say where a key lives, which changes how much it matters.
const (
	ContextSSHLogin = "ssh-login"      // your SSH keys and authorized_keys
	ContextSSHHost  = "ssh-known-host" // other servers' keys in known_hosts
	ContextCABundle = "ca-bundle"      // trust store shipped by an OS or library
	ContextTest     = "test"           // test code, or under a test or fixture folder
	ContextSigning  = "code-signing"   // signs code, firmware or boot images
	ContextRootCA   = "root-ca"        // your own root CA (not in the system trust store)
	ContextPublic   = "public-root"    // a public root CA copied into the project
	ContextTLS      = "tls-server"     // seen in a live TLS handshake (pqinventory probe)
	ContextSSH      = "ssh-server"     // seen in a live SSH handshake (pqinventory probe)
	ContextGeneral  = ""
)

// Finding is one use of cryptography found in a file.
type Finding struct {
	File        string   `json:"file"`
	Line        int      `json:"line,omitempty"`
	Kind        string   `json:"kind"` // certificate, private-key, public-key, ssh-public-key, ...
	Algorithm   string   `json:"algorithm"`
	KeyBits     int      `json:"key_bits,omitempty"`
	Curve       string   `json:"curve,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"` // SHA256 of the public key; same key in two files = same value
	Context     string   `json:"context,omitempty"`
	ThirdParty  bool     `json:"third_party,omitempty"` // someone else's key: you can't migrate it yourself
	Detail      string   `json:"detail,omitempty"`
	Risk        Risk     `json:"risk"`
	Reason      string   `json:"reason"`
	Fix         string   `json:"fix,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// CapRisk lowers the risk to at most max and records why.
func (f *Finding) CapRisk(max Risk, why string) {
	if f.Risk <= max {
		return
	}
	f.Notes = append(f.Notes, fmt.Sprintf("rated %s, not %s: %s", max, f.Risk, why))
	f.Risk = max
}
