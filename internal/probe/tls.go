package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/rules"
	"github.com/cagataycode/pqinventory/internal/scan"
)

// pqGroups are the post-quantum TLS key exchanges Go supports: three hybrids
// with ML-KEM (FIPS 203), and ML-KEM-1024 on its own.
var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

const (
	reasonTLSClassical = "Classical key exchange only: traffic recorded today can be decrypted once it's broken (harvest-now-decrypt-later)."
	fixTLSKEM          = "Enable the hybrid X25519MLKEM768 key exchange (TLS 1.3). OpenSSL 3.5+ and Go 1.24+ turn it on by default; BoringSSL supports it too."
)

func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return "RSA" // key transport: the client encrypts the secret to the server's RSA key
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	}
	return id.String()
}

// handshake completes one TLS handshake and hangs up. groups nil means Go's
// defaults, which offer X25519MLKEM768 first, like current browsers.
func handshake(ctx context.Context, addr, serverName string, groups []tls.CurveID, minVersion uint16, timeout time.Duration) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout) // covers the dial and the handshake
	defer cancel()
	d := &tls.Dialer{Config: &tls.Config{
		ServerName: serverName,
		// pqinventory only reads what the server offers in the handshake and sends
		// nothing over the connection, so it doesn't need to trust the
		// certificate. This also lets it check servers with private CAs.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         minVersion,
		CurvePreferences:   groups,
	}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

func probeTLS(ctx context.Context, t Target, timeout time.Duration) ([]finding.Finding, error) {
	addr := t.Addr()
	sni := t.Host
	if net.ParseIP(sni) != nil {
		sni = "" // no SNI for IP addresses
	}

	var notes []string
	st, err := handshake(ctx, addr, sni, nil, tls.VersionTLS10, timeout)
	if err != nil {
		// Some servers and middleboxes choke on the larger post-quantum
		// ClientHello. Try again without it before giving up.
		var err2 error
		if st, err2 = handshake(ctx, addr, sni, classicalGroups, tls.VersionTLS10, timeout); err2 != nil {
			return nil, err
		}
		notes = append(notes, "the handshake failed when post-quantum key exchange was offered ("+err.Error()+
			"), so the server or something in front of it may not handle large ClientHellos")
	}

	kx := finding.Finding{
		File:      addr,
		Kind:      "tls-key-exchange",
		Context:   finding.ContextTLS,
		Algorithm: groupName(st.CurveID),
		Detail:    tls.VersionName(st.Version) + ", " + tls.CipherSuiteName(st.CipherSuite),
		Notes:     notes,
	}
	switch {
	case st.Version < tls.VersionTLS12:
		kx.Risk = finding.Critical
		kx.Reason = tls.VersionName(st.Version) + " is deprecated (RFC 8996) and can't use post-quantum key exchange."
		kx.Fix = "Turn off TLS 1.0 and 1.1 and enable TLS 1.3. " + fixTLSKEM
	case st.Version < tls.VersionTLS13:
		kx.Risk = finding.High
		kx.Reason = "TLS 1.2 can't use post-quantum key exchange. " + reasonTLSClassical
		if st.CurveID == 0 {
			kx.Reason += " It also uses RSA key transport, so anyone who gets the server's private key can decrypt recorded traffic."
		}
		kx.Fix = "Enable TLS 1.3. " + fixTLSKEM
	case slices.Contains(pqGroups, st.CurveID):
		kx.Risk = finding.OK
		kx.Reason = "Post-quantum hybrid key exchange (ML-KEM, FIPS 203): traffic recorded today stays protected."
	default:
		kx.Risk = finding.High
		kx.Reason, kx.Fix = reasonTLSClassical, fixTLSKEM
		// Offer only post-quantum groups: does the server support one at all?
		if pq, err := handshake(ctx, addr, sni, pqGroups, tls.VersionTLS13, timeout); err == nil {
			kx.Reason = fmt.Sprintf("Supports %s, but picked %s when both were offered, so most clients get classical key exchange. %s",
				groupName(pq.CurveID), groupName(st.CurveID), reasonTLSClassical)
			kx.Fix = "Put X25519MLKEM768 first in the server's key exchange (group) preferences."
		}
	}
	out := []finding.Finding{kx}

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		// In TLS 1.3 and ECDHE the certificate's key only signs. With RSA key
		// transport (TLS 1.2, no curve) it also protects the session key.
		use := rules.Signature
		if st.CurveID == 0 && st.Version <= tls.VersionTLS12 {
			use = rules.KeyExchange
		}
		f := scan.CertificateFinding(leaf, use)
		f.File, f.Line, f.Context = addr, 0, finding.ContextTLS
		if leaf.Issuer.CommonName != "" {
			f.Detail += ", issued by " + leaf.Issuer.CommonName
		}
		out = append(out, f)
		out = append(out, chainP256(addr, st.PeerCertificates)...)
	}
	return out, nil
}

// chainP256 finds the CAs in a server's chain that Chrome will block: those
// the server sends, and the public root the chain ends at, which it doesn't.
func chainP256(addr string, chain []*x509.Certificate) []finding.Finding {
	var out []finding.Finding
	for _, c := range chain[1:] {
		if !scan.ChromeBlocks(c) {
			continue
		}
		f := scan.CertificateFinding(c, rules.Signature)
		f.File, f.Context = addr, finding.ContextTLS
		f.Detail += ", sent in the server's chain"
		out = append(out, f)
	}
	last := chain[len(chain)-1]
	selfSigned := bytes.Equal(last.RawSubject, last.RawIssuer) // a root the server sends was checked above
	if root, ok := scan.PublicIssuer(last); ok && root.P256 && !selfSigned {
		f := finding.Finding{
			File: addr, Kind: "certificate", Context: finding.ContextTLS,
			Algorithm: "ECDSA", KeyBits: 256, Curve: "P-256",
			Detail: "root CA " + root.Name + ", which the chain ends at (from the system trust store)",
		}
		v := rules.Classify("ECDSA", 256, rules.Signature)
		f.Risk, f.Reason, f.Fix = v.Risk, v.Reason, v.Fix
		scan.MarkChromeP256(&f, "the root CA "+root.Name)
		out = append(out, f)
	}
	return out
}
