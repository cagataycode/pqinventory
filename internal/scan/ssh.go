package scan

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"regexp"
	"strings"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/rules"
)

var sshKeyFiles = map[string]bool{"authorized_keys": true, "authorized_keys2": true, "known_hosts": true}

func isSSHKeyFile(base string) bool {
	return strings.HasSuffix(base, ".pub") || sshKeyFiles[base]
}

// sshLine matches "<type> <base64>" as found in .pub, authorized_keys and known_hosts.
var sshLine = regexp.MustCompile(`(?m)(?:^|[ \t])((?:ssh|ecdsa|sk)-[A-Za-z0-9@.\-]+)[ \t]+(AAAA[A-Za-z0-9+/]+={0,3})`)

func scanSSHPublic(data []byte) []finding.Finding {
	var out []finding.Finding
	for _, m := range sshLine.FindAllSubmatchIndex(data, -1) {
		typ := string(data[m[2]:m[3]])
		blob, err := base64.StdEncoding.DecodeString(string(data[m[4]:m[5]]))
		if err != nil {
			continue
		}
		ki, blobType, err := sshBlobInfo(blob)
		if err != nil || blobType != typ {
			continue // not really an SSH key
		}
		f := keyFinding("ssh-public-key", ki)
		f.Line = bytes.Count(data[:m[2]], []byte("\n")) + 1
		out = append(out, f)
	}
	return out
}

var errShort = errors.New("truncated SSH key data")

func readSSHString(b []byte) (s, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errShort
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errShort
	}
	return b[4 : 4+n], b[4+n:], nil
}

// sshBlobInfo describes an SSH public key blob (RFC 4253 wire format).
// SSH keys only sign: key exchange is negotiated separately per connection.
// The fingerprint matches what `ssh-keygen -l` prints.
func sshBlobInfo(blob []byte) (keyInfo, string, error) {
	ki, typ, err := sshBlobAlg(blob)
	ki.usage = rules.Signature
	ki.fingerprint = fingerprint(blob)
	return ki, typ, err
}

func sshBlobAlg(blob []byte) (keyInfo, string, error) {
	t, rest, err := readSSHString(blob)
	if err != nil {
		return keyInfo{}, "", err
	}
	typ := string(t)
	base := strings.TrimSuffix(typ, "-cert-v01@openssh.com")
	if base != typ { // SSH certificate: a nonce comes before the key fields
		if _, rest, err = readSSHString(rest); err != nil {
			return keyInfo{}, typ, err
		}
	}

	switch base {
	case "ssh-rsa":
		_, rest, err := readSSHString(rest) // public exponent
		if err != nil {
			return keyInfo{}, typ, err
		}
		n, _, err := readSSHString(rest) // modulus
		if err != nil {
			return keyInfo{}, typ, err
		}
		return keyInfo{alg: "RSA", bits: new(big.Int).SetBytes(n).BitLen()}, typ, nil
	case "ssh-dss":
		p, _, err := readSSHString(rest)
		if err != nil {
			return keyInfo{}, typ, err
		}
		return keyInfo{alg: "DSA", bits: new(big.Int).SetBytes(p).BitLen()}, typ, nil
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return keyInfo{alg: "Ed25519", bits: 256}, typ, nil
	case "ssh-ed448":
		return keyInfo{alg: "Ed448", bits: 448}, typ, nil
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return keyInfo{alg: "ECDSA", bits: 256, curve: "P-256"}, typ, nil
	case "ecdsa-sha2-nistp384":
		return keyInfo{alg: "ECDSA", bits: 384, curve: "P-384"}, typ, nil
	case "ecdsa-sha2-nistp521":
		return keyInfo{alg: "ECDSA", bits: 521, curve: "P-521"}, typ, nil
	case "ssh-mldsa44-ed25519":
		return keyInfo{alg: "ML-DSA-44", detail: "hybrid with Ed25519"}, typ, nil
	}
	if strings.Contains(base, "mldsa") { // OpenSSH 10.4 and 10.5's experimental names
		return keyInfo{alg: "ML-DSA", detail: "experimental OpenSSH 10.4-10.5 key type; OpenSSH 10.6 needs it regenerated"}, typ, nil
	}
	return keyInfo{alg: "unknown", detail: typ}, typ, nil
}

const openSSHMagic = "openssh-key-v1\x00"

// openSSHPrivate reads the public half of an "OPENSSH PRIVATE KEY", which is
// stored unencrypted even when the key has a passphrase.
func openSSHPrivate(der []byte) (finding.Finding, error) {
	if !bytes.HasPrefix(der, []byte(openSSHMagic)) {
		return finding.Finding{}, errors.New("not an openssh-key-v1 key")
	}
	rest := der[len(openSSHMagic):]
	cipher, rest, err := readSSHString(rest)
	if err != nil {
		return finding.Finding{}, err
	}
	for range 2 { // KDF name, KDF options
		if _, rest, err = readSSHString(rest); err != nil {
			return finding.Finding{}, err
		}
	}
	if len(rest) < 4 {
		return finding.Finding{}, errShort
	}
	pub, _, err := readSSHString(rest[4:]) // skip key count, read first public key
	if err != nil {
		return finding.Finding{}, err
	}
	ki, _, err := sshBlobInfo(pub)
	if err != nil {
		return finding.Finding{}, err
	}
	f := keyFinding("ssh-private-key", ki)
	if string(cipher) != "none" {
		f.Notes = append(f.Notes, "passphrase-protected")
	}
	return f, nil
}
