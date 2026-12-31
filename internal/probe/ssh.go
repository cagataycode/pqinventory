package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/rules"
)

// An SSH server lists the key exchanges and host key types it supports in its
// first message (KEXINIT, RFC 4253 section 7.1), sent right after the version
// line. pqinventory reads that message and hangs up: no key exchange, no login.

const sshKexInit = 20

const (
	fixSSHKEM = "Upgrade the server to OpenSSH 9.9 or later, which adds mlkem768x25519-sha256 (the default from OpenSSH 10.0), " +
		"or add it to KexAlgorithms in sshd_config."
	fixSSHHostKey = "Add a post-quantum ssh-mldsa44-ed25519 host key (OpenSSH 10.6 or later: `ssh-keygen -t mldsa44-ed25519`, then a HostKey line in sshd_config) beside this one. " +
		"Keep this key until clients older than 10.6 are gone. Key exchange matters more."
)

func probeSSH(ctx context.Context, t Target, timeout time.Duration) ([]finding.Finding, error) {
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", t.Addr())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // cancelling hangs up mid-read
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, "SSH-2.0-pqinventory\r\n"); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(conn, 64<<10)
	software, err := readVersion(r)
	if err != nil {
		return nil, err
	}
	payload, err := readPacket(r)
	if err != nil {
		return nil, fmt.Errorf("reading the server's key exchange offer: %w", err)
	}
	kex, hostKeys, err := parseKexInit(payload)
	if err != nil {
		return nil, err
	}
	return sshFindings(t.Addr(), software, kex, hostKeys), nil
}

// readVersion reads the server's "SSH-2.0-software" line. Servers may send
// other lines first (RFC 4253 section 4.2).
func readVersion(r *bufio.Reader) (string, error) {
	for range 50 {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return "", fmt.Errorf("no SSH version line: %w", err)
		}
		s := strings.TrimRight(string(line), "\r\n")
		if v, ok := strings.CutPrefix(s, "SSH-2.0-"); ok {
			return v, nil
		}
		if v, ok := strings.CutPrefix(s, "SSH-1.99-"); ok { // speaks both 1 and 2
			return v, nil
		}
		if strings.HasPrefix(s, "SSH-") {
			return "", fmt.Errorf("server only speaks the obsolete SSH protocol 1 (%s)", s)
		}
	}
	return "", errors.New("no SSH version line in the first 50 lines")
}

// readPacket reads one unencrypted SSH binary packet and returns its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n, pad := binary.BigEndian.Uint32(hdr[:4]), uint32(hdr[4])
	if n < 2 || n > 256<<10 || pad+1 >= n {
		return nil, fmt.Errorf("bad packet length %d", n)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:n-1-pad], nil
}

// parseKexInit returns the first two name-lists of a KEXINIT message: key
// exchange methods and host key types, in the server's order of preference.
func parseKexInit(p []byte) (kex, hostKeys []string, err error) {
	if len(p) < 17 || p[0] != sshKexInit {
		return nil, nil, errors.New("the server's first message isn't a key exchange offer")
	}
	rest := p[17:] // message type and a 16-byte cookie
	var lists [2][]string
	for i := range lists {
		if len(rest) < 4 {
			return nil, nil, errors.New("truncated key exchange offer")
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return nil, nil, errors.New("truncated key exchange offer")
		}
		if n > 0 {
			lists[i] = strings.Split(string(rest[4:4+n]), ",")
		}
		rest = rest[4+n:]
	}
	return lists[0], lists[1], nil
}

// sshKexShort drops hash and vendor suffixes for the table: mlkem768x25519,
// curve25519, diffie-hellman-group14.
func sshKexShort(name string) string {
	name, _, _ = strings.Cut(name, "@")
	for _, s := range []string{"-sha256", "-sha384", "-sha512", "-sha1"} {
		name = strings.TrimSuffix(name, s)
	}
	return name
}

func sshFindings(addr, software string, kex, hostKeys []string) []finding.Finding {
	// Drop the pseudo-methods that signal protocol extensions.
	kex = slices.DeleteFunc(slices.Clone(kex), func(k string) bool {
		return strings.HasPrefix(k, "ext-info-") || strings.HasPrefix(k, "kex-strict-")
	})
	server := func(kind string) finding.Finding {
		return finding.Finding{File: addr, Kind: kind, Context: finding.ContextSSH}
	}

	kx := server("ssh-key-exchange")
	kx.Detail = software + "; offers " + strings.Join(kex, ", ")
	mlkem := slices.IndexFunc(kex, func(k string) bool { return strings.HasPrefix(k, "mlkem") })
	sntrup := slices.IndexFunc(kex, func(k string) bool { return strings.HasPrefix(k, "sntrup") })
	switch {
	case mlkem >= 0:
		kx.Algorithm, kx.Risk = sshKexShort(kex[mlkem]), finding.OK
		kx.Reason = "Offers " + kex[mlkem] + ", a post-quantum hybrid key exchange (ML-KEM, FIPS 203). Clients that support it (OpenSSH 9.9+) use it."
	case sntrup >= 0:
		kx.Algorithm, kx.Risk = sshKexShort(kex[sntrup]), finding.OK
		kx.Reason = "Offers " + kex[sntrup] + ", a post-quantum hybrid key exchange, though not one built on a NIST standard."
		kx.Fix = "Upgrade to OpenSSH 9.9 or later for mlkem768x25519-sha256, the hybrid built on NIST's ML-KEM (preferred from OpenSSH 10.0)."
	default:
		kx.Algorithm, kx.Risk = "classical", finding.High
		if len(kex) > 0 {
			kx.Algorithm = sshKexShort(kex[0])
		}
		kx.Reason = "Classical key exchange only: sessions recorded today can be decrypted once it's broken (harvest-now-decrypt-later)."
		kx.Fix = fixSSHKEM
	}
	out := []finding.Finding{kx}

	if slices.Contains(kex, "diffie-hellman-group1-sha1") {
		weak := server("ssh-key-exchange")
		weak.Algorithm, weak.Risk, weak.Detail = "DH-1024", finding.Critical, kx.Detail
		weak.Reason = "Still accepts diffie-hellman-group1-sha1: 1024-bit Diffie-Hellman, which is considered breakable today."
		weak.Fix = "Remove diffie-hellman-group1-sha1 from KexAlgorithms."
		out = append(out, weak)
	}

	// One finding per host key algorithm, however many signature variants
	// (rsa-sha2-256, rsa-sha2-512, ssh-rsa) the server lists for it.
	type family struct {
		alg, curve string
		bits       int
		names      []string
	}
	var families []*family
	for _, name := range hostKeys {
		alg, curve, bits, ok := hostKeyAlg(name)
		if !ok {
			continue
		}
		i := slices.IndexFunc(families, func(f *family) bool { return f.alg == alg && f.curve == curve })
		if i < 0 {
			families = append(families, &family{alg: alg, curve: curve, bits: bits})
			i = len(families) - 1
		}
		families[i].names = append(families[i].names, name)
	}
	for _, fam := range families {
		f := server("ssh-host-key")
		f.Algorithm, f.Curve, f.KeyBits = fam.alg, fam.curve, fam.bits
		v := rules.Classify(fam.alg, fam.bits, rules.Signature)
		f.Risk, f.Reason, f.Fix = v.Risk, v.Reason, v.Fix
		switch {
		case v.Risk == finding.Medium:
			f.Fix = fixSSHHostKey
		case rules.SmallCurve(fam.alg, fam.bits):
			f.Fix = fixSSHHostKey + " " + rules.SmallCurveInterimSSH
		}
		f.Detail = "offered as " + strings.Join(fam.names, ", ")
		if fam.alg == "RSA" {
			f.Detail += "; the key size isn't sent until the key exchange"
		}
		out = append(out, f)
	}
	return out
}

// hostKeyAlg maps an SSH host key type to an algorithm, curve and key size.
func hostKeyAlg(name string) (alg, curve string, bits int, ok bool) {
	name = strings.TrimSuffix(name, "-cert-v01@openssh.com") // host certificates
	switch {
	case name == "ssh-ed25519" || name == "sk-ssh-ed25519@openssh.com":
		return "Ed25519", "", 256, true
	case name == "ssh-ed448":
		return "Ed448", "", 456, true
	case strings.HasPrefix(name, "ecdsa-sha2-nistp") || strings.HasPrefix(name, "sk-ecdsa-sha2-nistp"):
		size := strings.TrimSuffix(name[strings.Index(name, "nistp")+5:], "@openssh.com")
		var n int
		fmt.Sscan(size, &n)
		return "ECDSA", "P-" + size, n, n > 0
	case name == "ssh-rsa" || name == "rsa-sha2-256" || name == "rsa-sha2-512":
		return "RSA", "", 0, true
	case name == "ssh-dss":
		return "DSA", "", 0, true
	case name == "ssh-mldsa44-ed25519":
		return "ML-DSA-44", "", 0, true
	case strings.Contains(name, "mldsa"): // experimental names from OpenSSH 10.4 and 10.5
		return "ML-DSA", "", 0, true
	}
	return "", "", 0, false
}
