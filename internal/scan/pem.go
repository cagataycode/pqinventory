package scan

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"

	"github.com/cagataycode/pqinventory/internal/finding"
)

const beginMarker = "-----BEGIN "

// scanPEM finds every PEM block in data, including blocks embedded in
// source code or config files, and reports the line each starts on.
func scanPEM(data []byte) []finding.Finding {
	var out []finding.Finding
	offset := 0
	for offset < len(data) {
		idx := bytes.Index(data[offset:], []byte(beginMarker))
		if idx < 0 {
			break
		}
		start := offset + idx
		block, rest := pem.Decode(data[start:])
		next := len(data) - len(rest)
		if block == nil {
			var end int
			if block, end = embeddedPEM(data[start:]); block == nil {
				offset = start + len(beginMarker)
				continue
			}
			next = start + end
		}
		line := bytes.Count(data[:start], []byte("\n")) + 1
		for _, f := range fromPEMBlock(block) {
			f.Line = line
			out = append(out, f)
		}
		offset = next
	}
	return out
}

// embeddedPEM recovers PEM blocks that Go's parser rejects because of how
// they're embedded in code or config:
//   - text after the END marker on the same line:  -----END PRIVATE KEY-----`;
//   - escaped newlines in JSON, .env or YAML strings: "-----BEGIN ...-----\nMIIE...\n-----END ...-----\n"
//
// data starts at "-----BEGIN ". It returns the block and how many bytes it used.
func embeddedPEM(data []byte) (*pem.Block, int) {
	header := data[len(beginMarker):]
	typEnd := bytes.Index(header, []byte("-----"))
	if typEnd <= 0 || typEnd > 64 {
		return nil, 0
	}
	endMarker := []byte("-----END " + string(header[:typEnd]) + "-----")
	window := data[:min(len(data), 256<<10)] // keys are small; don't scan huge files twice
	endIdx := bytes.Index(window, endMarker)
	if endIdx < 0 {
		return nil, 0
	}
	used := endIdx + len(endMarker)
	candidate := append([]byte{}, data[:used]...)
	candidate = bytes.ReplaceAll(candidate, []byte(`\r\n`), []byte("\n"))
	candidate = bytes.ReplaceAll(candidate, []byte(`\n`), []byte("\n"))
	candidate = append(candidate, '\n')
	block, _ := pem.Decode(candidate)
	return block, used
}

// legacyKeyAlgs names the algorithm of old-style (OpenSSL "traditional") PEM
// keys from the block type, which stays readable when the key is encrypted.
var legacyKeyAlgs = map[string]string{"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECDSA", "DSA PRIVATE KEY": "DSA"}

func fromPEMBlock(b *pem.Block) []finding.Finding {
	if _, encrypted := b.Headers["Proc-Type"]; encrypted {
		alg, ok := legacyKeyAlgs[b.Type]
		if !ok {
			return []finding.Finding{encryptedKey()}
		}
		f := keyFinding("private-key", keyInfo{alg: alg, detail: "encrypted"})
		f.Notes = append(f.Notes, "passphrase-protected: the algorithm comes from the PEM header; the key size can't be read without the passphrase")
		return []finding.Finding{f}
	}

	var f finding.Finding
	switch b.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		switch {
		case err == nil:
			f = certFinding(c)
		default:
			var ok bool
			if f, ok = partialCert(b.Bytes, err); !ok {
				f = unreadable("certificate", err)
			}
		}
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil {
			f = unreadable("certificate-request", err)
			break
		}
		ki := describeKey(csr.PublicKey)
		if ki.alg == "unknown" {
			if fk, ok := algFromDER(csr.RawSubjectPublicKeyInfo, false); ok {
				ki = fk
			}
		}
		f = keyFinding("certificate-request", ki)
		if cn := csr.Subject.CommonName; cn != "" {
			f.Detail = "subject " + cn
		}
	case "PRIVATE KEY":
		f = parseKey("private-key", b.Bytes, x509.ParsePKCS8PrivateKey, pkcs8Fallback)
	case "RSA PRIVATE KEY":
		f = parseKey("private-key", b.Bytes, func(d []byte) (any, error) { return x509.ParsePKCS1PrivateKey(d) }, nil)
	case "EC PRIVATE KEY":
		f = parseKey("private-key", b.Bytes, func(d []byte) (any, error) { return x509.ParseECPrivateKey(d) }, nil)
	case "DSA PRIVATE KEY":
		f = keyFinding("private-key", keyInfo{alg: "DSA"})
	case "ENCRYPTED PRIVATE KEY":
		f = encryptedKey()
	case "PUBLIC KEY":
		f = parseKey("public-key", b.Bytes, x509.ParsePKIXPublicKey, spkiFallback)
	case "RSA PUBLIC KEY":
		f = parseKey("public-key", b.Bytes, func(d []byte) (any, error) { return x509.ParsePKCS1PublicKey(d) }, nil)
	case "OPENSSH PRIVATE KEY":
		var err error
		if f, err = openSSHPrivate(b.Bytes); err != nil {
			f = unreadable("ssh-private-key", err)
		}
	default:
		return nil // not a key or certificate (e.g. PGP blocks, DH params)
	}
	return []finding.Finding{f}
}

// derExts are extensions whose files may hold raw (binary DER) keys or certificates.
// .pk8 is Android's signing key format (PKCS #8); .x509 is the Linux kernel's
// module signing certificate (certs/signing_key.x509).
var derExts = map[string]bool{".der": true, ".cer": true, ".crt": true, ".key": true, ".pk8": true, ".x509": true}

func scanDER(data []byte) (finding.Finding, bool) {
	if c, err := x509.ParseCertificate(data); err == nil {
		return certFinding(c), true
	}
	if k, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return keyFinding("private-key", describeKey(k)), true
	}
	if k, err := x509.ParsePKIXPublicKey(data); err == nil {
		return keyFinding("public-key", describeKey(k)), true
	}
	// Post-quantum keys: only trust OIDs we recognise, so random binary
	// files that happen to parse as ASN.1 aren't reported.
	if ki, ok := algFromDER(data, true); ok && ki.alg != "unknown" {
		return keyFinding("private-key", ki), true
	}
	if ki, ok := algFromDER(data, false); ok && ki.alg != "unknown" {
		return keyFinding("public-key", ki), true
	}
	if _, err := x509.ParseCertificate(data); err != nil {
		if f, ok := partialCert(data, err); ok && f.Algorithm != "unknown" {
			return f, true
		}
	}
	return finding.Finding{}, false
}
