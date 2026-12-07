package scan

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // deprecated, but needed to recognise legacy DSA keys
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/rules"
)

type keyInfo struct {
	alg         string
	bits        int
	curve       string
	detail      string
	usage       rules.Usage
	fingerprint string
}

// fingerprint formats a SHA-256 hash the way ssh-keygen -l does.
func fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// publicOf returns the public half of a private key, or k itself.
func publicOf(k any) any {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	case *ecdh.PrivateKey:
		return k.PublicKey()
	case *dsa.PrivateKey:
		return &k.PublicKey
	case *mldsa.PrivateKey:
		return k.PublicKey()
	}
	return k
}

// describeKey names a key that Go's standard library could parse.
func describeKey(k any) keyInfo {
	pub := publicOf(k)
	ki := describePublic(pub)
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		ki.fingerprint = fingerprint(der)
	}
	return ki
}

func describePublic(k any) keyInfo {
	switch k := k.(type) {
	case *rsa.PublicKey:
		return keyInfo{alg: "RSA", bits: k.N.BitLen()}
	case *ecdsa.PublicKey:
		p := k.Curve.Params()
		return keyInfo{alg: "ECDSA", bits: p.BitSize, curve: p.Name}
	case ed25519.PublicKey:
		return keyInfo{alg: "Ed25519", bits: 256}
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return keyInfo{alg: "X25519", bits: 256, usage: rules.KeyExchange}
		}
		return keyInfo{alg: "ECDH", curve: fmt.Sprint(k.Curve()), usage: rules.KeyExchange}
	case *dsa.PublicKey:
		return keyInfo{alg: "DSA", bits: k.P.BitLen()}
	case *mldsa.PublicKey:
		return keyInfo{alg: k.Parameters().String()}
	}
	return keyInfo{alg: "unknown", detail: fmt.Sprintf("%T", k)}
}

// oidNames maps algorithm OIDs to names, for keys Go's x509 package
// can't parse (yet), such as ML-KEM.
var oidNames = map[string]string{
	"1.2.840.113549.1.1.1": "RSA",
	"1.2.840.10045.2.1":    "ECDSA",
	"1.2.840.10040.4.1":    "DSA",
	"1.3.101.110":          "X25519",
	"1.3.101.111":          "X448",
	"1.3.101.112":          "Ed25519",
	"1.3.101.113":          "Ed448",
	// FIPS 204
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	// FIPS 205
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	// FIPS 203
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	// Stateful hash-based signatures, NIST SP 800-208 (RFC 9708, RFC 9802)
	"1.2.840.113549.1.9.16.3.17": "HSS/LMS",
	"1.3.6.1.5.5.7.6.34":         "XMSS",
	"1.3.6.1.5.5.7.6.35":         "XMSS^MT",
}

// codeSigningEKUs are the extended key usages that let a certificate sign code.
var codeSigningEKUs = map[x509.ExtKeyUsage]bool{
	x509.ExtKeyUsageCodeSigning:                    true,
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: true,
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     true,
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// algFromDER reads the algorithm OID of a SubjectPublicKeyInfo
// (skipVersion=false) or a PKCS #8 private key (skipVersion=true).
// It reports ok=false when the bytes don't have that shape.
func algFromDER(der []byte, skipVersion bool) (keyInfo, bool) {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return keyInfo{}, false
	}
	rest := outer.Bytes
	if skipVersion {
		var version int
		r, err := asn1.Unmarshal(rest, &version)
		if err != nil {
			return keyInfo{}, false
		}
		rest = r
	}
	var ai algorithmIdentifier
	if _, err := asn1.Unmarshal(rest, &ai); err != nil {
		return keyInfo{}, false
	}
	oid := ai.Algorithm.String()
	ki := keyInfo{alg: "unknown", detail: "OID " + oid}
	if name, ok := oidNames[oid]; ok {
		ki = keyInfo{alg: name}
	}
	if !skipVersion {
		ki.fingerprint = fingerprint(der)
	}
	return ki, true
}

func keyFinding(kind string, ki keyInfo) finding.Finding {
	v := rules.Classify(ki.alg, ki.bits, ki.usage)
	return finding.Finding{
		Kind:        kind,
		Algorithm:   ki.alg,
		KeyBits:     ki.bits,
		Curve:       ki.curve,
		Fingerprint: ki.fingerprint,
		Detail:      ki.detail,
		Risk:        v.Risk,
		Reason:      v.Reason,
		Fix:         v.Fix,
	}
}

func unreadable(kind string, err error) finding.Finding {
	f := keyFinding(kind, keyInfo{alg: "unknown"})
	f.Notes = []string{"parse error: " + err.Error()}
	return f
}

func encryptedKey() finding.Finding {
	f := keyFinding("private-key", keyInfo{alg: "unknown", detail: "encrypted"})
	f.Reason = "Encrypted private key; its algorithm can't be read without the passphrase. Check it manually."
	return f
}

// parseKey tries the standard library first, then falls back to reading the
// OID: when the library can't parse the key, or returns a key type we don't
// know (newer Go versions keep adding post-quantum types).
func parseKey(kind string, der []byte, parse func([]byte) (any, error), fallback func([]byte) (keyInfo, bool)) finding.Finding {
	k, err := parse(der)
	if err == nil {
		ki := describeKey(k)
		if ki.alg == "unknown" && fallback != nil {
			if fk, ok := fallback(der); ok {
				return keyFinding(kind, fk)
			}
		}
		return keyFinding(kind, ki)
	}
	if fallback != nil {
		if ki, ok := fallback(der); ok {
			return keyFinding(kind, ki)
		}
	}
	return unreadable(kind, err)
}

func spkiFallback(der []byte) (keyInfo, bool)  { return algFromDER(der, false) }
func pkcs8Fallback(der []byte) (keyInfo, bool) { return algFromDER(der, true) }

var weakSignatures = map[x509.SignatureAlgorithm]bool{
	x509.MD2WithRSA:    true,
	x509.MD5WithRSA:    true,
	x509.SHA1WithRSA:   true,
	x509.DSAWithSHA1:   true,
	x509.ECDSAWithSHA1: true,
}

// partialCert handles certificates Go's strict parser rejects (some old root
// CAs have negative serial numbers, for example) by reading only the public key.
func partialCert(der []byte, parseErr error) (finding.Finding, bool) {
	spki, ok := spkiFromCert(der)
	if !ok {
		return finding.Finding{}, false
	}
	var ki keyInfo
	if k, err := x509.ParsePKIXPublicKey(spki); err == nil {
		ki = describeKey(k)
	} else if fk, ok := algFromDER(spki, false); ok {
		ki = fk
	} else {
		return finding.Finding{}, false
	}
	ki.fingerprint = fingerprint(spki)
	f := keyFinding("certificate", ki)
	f.Notes = append(f.Notes, "only the public key could be read ("+parseErr.Error()+")")
	return f, true
}

// spkiFromCert finds the SubjectPublicKeyInfo inside a certificate without
// validating anything else. tbsCertificate is: [0] version (optional),
// serial, signature algorithm, issuer, validity, subject, public key, ...
func spkiFromCert(der []byte) ([]byte, bool) {
	var cert, tbs asn1.RawValue
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		return nil, false
	}
	if _, err := asn1.Unmarshal(cert.Bytes, &tbs); err != nil {
		return nil, false
	}
	var fields []asn1.RawValue
	for rest := tbs.Bytes; len(rest) > 0 && len(fields) < 7; {
		var v asn1.RawValue
		r, err := asn1.Unmarshal(rest, &v)
		if err != nil {
			return nil, false
		}
		fields = append(fields, v)
		rest = r
	}
	i := 5
	if len(fields) > 0 && fields[0].Class == asn1.ClassContextSpecific && fields[0].Tag == 0 {
		i = 6
	}
	if i >= len(fields) || fields[i].Tag != asn1.TagSequence {
		return nil, false
	}
	return fields[i].FullBytes, true
}

// certUsage tells whether a certificate's key may be used for key exchange.
// CA certificates and certificates limited to signing can't be.
func certUsage(c *x509.Certificate) rules.Usage {
	if c.IsCA {
		return rules.Signature
	}
	if c.KeyUsage == 0 {
		return rules.AnyUsage // no KeyUsage extension: anything goes
	}
	if c.KeyUsage&(x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement|x509.KeyUsageDataEncipherment) != 0 {
		return rules.KeyExchange
	}
	return rules.Signature
}

func certFinding(c *x509.Certificate) finding.Finding { return CertificateFinding(c, certUsage(c)) }

// CertificateFinding rates a certificate whose key is used as use says. A file
// scan reads the use from the certificate; a live TLS handshake knows it.
func CertificateFinding(c *x509.Certificate, use rules.Usage) finding.Finding {
	ki := describeKey(c.PublicKey)
	if c.PublicKey == nil || ki.alg == "unknown" {
		if fk, ok := algFromDER(c.RawSubjectPublicKeyInfo, false); ok {
			ki = fk
		}
	}
	ki.usage = use
	ki.fingerprint = fingerprint(c.RawSubjectPublicKeyInfo)
	f := keyFinding("certificate", ki)

	subject := c.Subject.CommonName
	if subject == "" {
		subject = c.Subject.String()
	}
	var detail []string
	if ki.detail != "" {
		detail = append(detail, ki.detail)
	}
	if subject != "" {
		detail = append(detail, "subject "+subject)
	}
	if c.IsCA {
		detail = append(detail, "CA")
	}
	detail = append(detail, "signed with "+c.SignatureAlgorithm.String())
	f.Detail = strings.Join(detail, ", ")

	// Mark what kind of certificate this is; applyContext rates it.
	selfSigned := bytes.Equal(c.RawSubject, c.RawIssuer)
	switch {
	case selfSigned && systemTrust().roots[f.Fingerprint]:
		f.Context = finding.ContextPublic // includes old v1 roots without the CA flag
	case slices.ContainsFunc(c.ExtKeyUsage, func(u x509.ExtKeyUsage) bool { return codeSigningEKUs[u] }):
		f.Context = finding.ContextSigning
	case selfSigned && c.IsCA:
		f.Context = finding.ContextRootCA
	}

	if weakSignatures[c.SignatureAlgorithm] {
		f.Risk = finding.Critical
		f.Reason = "Signed with " + c.SignatureAlgorithm.String() + ", which is broken today. " + f.Reason
		f.Fix = strings.TrimSpace("Reissue the certificate with a SHA-256 or stronger signature. " + f.Fix)
	}
	if ChromeBlocks(c) && !selfSigned {
		MarkChromeP256(&f, "this CA")
	}
	if time.Now().After(c.NotAfter) {
		why := "expired on " + c.NotAfter.Format("2006-01-02") + "; remove it, and check its replacement doesn't use the same algorithm"
		if f.Risk > finding.Low {
			f.CapRisk(finding.Low, why)
		} else {
			f.Notes = append(f.Notes, why)
		}
	}
	return f
}
