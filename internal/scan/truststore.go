package scan

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"sync"
)

// The system's trust store tells a public root CA copied into a project
// (Let's Encrypt's ISRG Root X1, AmazonRootCA1.pem in IoT code) from your own
// (a company, cluster or device CA). Roots are matched by public key, so a
// reissued root still matches.

// trustStoreFiles are where operating systems keep their root CAs, in the
// order Go's crypto/x509 looks for them. The first one found is used.
var trustStoreFiles = []string{
	"/etc/ssl/cert.pem",                                 // macOS, Alpine
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Arch, Gentoo
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7+
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
}

type trustStore struct {
	roots   map[string]bool     // SHA-256 fingerprints of the roots' public keys
	subject map[string]RootInfo // the roots Go can parse, by raw subject: who issued a certificate
	file    string              // where they came from; "" if no store was found
}

// RootInfo is what a certificate's issuer lookup needs to know about a root.
type RootInfo struct {
	Name string // the root's common name
	P256 bool   // it has an ECDSA P-256 key
}

// systemTrust loads the trust store once per run. Tests replace it.
var systemTrust = sync.OnceValue(func() trustStore {
	paths := trustStoreFiles
	if f := os.Getenv("SSL_CERT_FILE"); f != "" { // the same override OpenSSL and Go honor
		paths = []string{f}
	}
	return loadTrustStore(paths)
})

func loadTrustStore(paths []string) trustStore {
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		ts := trustStore{roots: map[string]bool{}, subject: map[string]RootInfo{}, file: p}
		for rest := data; ; {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			// spkiFromCert, not x509.ParseCertificate: some real roots
			// (negative serial numbers) are rejected by Go's parser.
			if spki, ok := spkiFromCert(b.Bytes); ok && b.Type == "CERTIFICATE" {
				ts.roots[fingerprint(spki)] = true
				if c, err := x509.ParseCertificate(b.Bytes); err == nil {
					ts.subject[string(c.RawSubject)] = RootInfo{c.Subject.CommonName, isP256(c.PublicKey)}
				}
			}
		}
		if len(ts.roots) > 0 {
			return ts
		}
	}
	return trustStore{}
}
