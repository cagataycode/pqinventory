package scan

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/cagataycode/pqinventory/internal/finding"
)

// Keystores hold private keys behind a password, but often keep their
// certificates readable: a Java keystore (JKS, JCEKS) always does, and a
// PKCS #12 file (.p12, .pfx) sometimes does. A key's certificate names the
// key's algorithm, so pqinventory reports what it can read without the password,
// and says so when part of a keystore stays locked.

const (
	jksMagic   = 0xFEEDFEED
	jceksMagic = 0xCECECECE
)

// keystoreExts are file names that mean a keystore even when pqinventory can't
// read the format (Bouncy Castle's .bks, or a PKCS #12 file in BER encoding).
var keystoreExts = map[string]string{
	".jks": "Java keystore", ".jceks": "JCEKS keystore", ".keystore": "keystore", ".truststore": "keystore",
	".p12": "PKCS #12 file", ".pfx": "PKCS #12 file", ".bks": "Bouncy Castle keystore",
}

// scanKeystore reads a keystore. ok is false when data isn't one.
func scanKeystore(base string, data []byte) (fs []finding.Finding, ok bool) {
	if len(data) >= 4 {
		switch binary.BigEndian.Uint32(data) {
		case jksMagic:
			return scanJKS(data, "Java keystore"), true
		case jceksMagic:
			return scanJKS(data, "JCEKS keystore"), true
		}
	}
	if pfx, ok := parsePFX(data); ok {
		return scanPKCS12(pfx), true
	}
	if format, ok := keystoreExts[strings.ToLower(filepath.Ext(base))]; ok && len(data) > 0 {
		return []finding.Finding{lockedKeystore(format, "pqinventory can't read this keystore format, so the algorithms of its keys are unknown.")}, true
	}
	return nil, false
}

// lockedKeystore stands for the keys pqinventory couldn't see in a keystore, so
// a keystore never disappears from the report just because it's locked.
// why is a sentence saying what couldn't be read.
func lockedKeystore(format, why string) finding.Finding {
	f := keyFinding("keystore", keyInfo{alg: "unknown", detail: format})
	f.Reason = why + " Check them manually: `keytool -list -v -keystore FILE` (Java) or " +
		"`openssl pkcs12 -info -in FILE` (PKCS #12); both ask for the password."
	return f
}

const unreadableCert = "pqinventory couldn't read a key's certificate, so the key's algorithm is unknown."

// keyFromCert describes a keystore's private key by its certificate, which
// holds the same public key.
func keyFromCert(certDER []byte, detail, how string) finding.Finding {
	var ki keyInfo
	if c, err := x509.ParseCertificate(certDER); err == nil && c.PublicKey != nil {
		ki = describeKey(c.PublicKey)
	}
	if ki.alg == "" || ki.alg == "unknown" {
		spki, ok := spkiFromCert(certDER)
		if !ok {
			return lockedKeystore(detail, unreadableCert)
		}
		if ki, ok = algFromDER(spki, false); !ok {
			return lockedKeystore(detail, unreadableCert)
		}
	}
	ki.detail = detail
	f := keyFinding("private-key", ki)
	f.Notes = append(f.Notes, "password-protected: the algorithm comes from "+how)
	return f
}

// certFromDER reports a certificate, reading what it can of one Go rejects.
func certFromDER(der []byte) finding.Finding {
	c, err := x509.ParseCertificate(der)
	if err == nil {
		return certFinding(c)
	}
	if f, ok := partialCert(der, err); ok {
		return f
	}
	return unreadable("certificate", err)
}

// ---------- Java keystores ----------

// reader reads a JKS file's big-endian fields and remembers the first error.
type reader struct {
	b   []byte
	err error
}

func (r *reader) next(n uint32) []byte {
	if r.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(r.b)) {
		r.err = errors.New("truncated")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u32() uint32 {
	if b := r.next(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) utf() string {
	b := r.next(2)
	if b == nil {
		return ""
	}
	return string(r.next(uint32(binary.BigEndian.Uint16(b))))
}

// scanJKS reads a JKS or JCEKS keystore. Its layout (from OpenJDK's
// JavaKeyStore): magic, version, entry count, then per entry a tag, alias
// and timestamp. Private-key entries hold the encrypted key and its
// certificate chain; trusted-certificate entries hold one certificate.
// Certificates are stored in the clear.
func scanJKS(data []byte, format string) []finding.Finding {
	r := &reader{b: data[4:]}
	version := r.u32()
	count := r.u32()
	cert := func() []byte {
		if version == 2 {
			r.utf() // certificate type, "X.509"
		}
		return r.next(r.u32())
	}

	var out []finding.Finding
	locked := ""
entries:
	for i := uint32(0); i < count && r.err == nil; i++ {
		tag := r.u32()
		alias := r.utf()
		r.next(8) // creation time
		detail := fmt.Sprintf("%s, alias %q", format, alias)
		switch tag {
		case 1: // private key and its certificate chain
			r.next(r.u32()) // the key, encrypted with the keystore's password
			n := r.u32()
			var chain [][]byte
			for j := uint32(0); j < n && r.err == nil; j++ {
				chain = append(chain, cert())
			}
			if r.err != nil {
				break entries
			}
			if len(chain) == 0 {
				out = append(out, lockedKeystore(detail, "A key in this keystore has no certificate, so its algorithm is unknown."))
				continue
			}
			out = append(out, keyFromCert(chain[0], detail, "its certificate"))
			for _, der := range chain {
				f := certFromDER(der)
				f.Notes = append(f.Notes, "in "+detail)
				out = append(out, f)
			}
		case 2: // trusted certificate
			der := cert()
			if r.err != nil {
				break entries
			}
			f := certFromDER(der)
			f.Notes = append(f.Notes, "in "+detail)
			out = append(out, f)
		default: // 3: a JCEKS secret key, stored as a serialized Java object pqinventory can't step over
			locked = fmt.Sprintf("pqinventory can't read entry %q (a JCEKS secret key) or the entries after it, so their algorithms are unknown.", alias)
			break entries
		}
	}
	if r.err != nil {
		locked = "pqinventory couldn't read the whole keystore (it may be truncated or corrupt), so some keys' algorithms are unknown."
	}
	if locked != "" {
		out = append(out, lockedKeystore(format, locked))
	}
	return out
}

// ---------- PKCS #12 ----------

var (
	oidData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidKeyBag          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedKeyBag  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidSafeContentsBag = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 6}
	oidX509Cert        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidFriendlyName    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidLocalKeyID      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
)

// RFC 7292's structures, as far as pqinventory needs them.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type pfxPDU struct {
	Version  int
	AuthSafe contentInfo
	MacData  asn1.RawValue `asn1:"optional"`
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue     `asn1:"tag:0,explicit"`
	Attributes []pkcs12Attribute `asn1:"set,optional"`
}

type pkcs12Attribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

// parsePFX recognises a PKCS #12 file: version 3 around a PKCS #7 content.
func parsePFX(data []byte) (pfxPDU, bool) {
	if len(data) < 2 || data[0] != 0x30 {
		return pfxPDU{}, false
	}
	var pfx pfxPDU
	if _, err := asn1.Unmarshal(data, &pfx); err != nil || pfx.Version != 3 {
		return pfxPDU{}, false
	}
	pkcs7 := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7}
	ct := pfx.AuthSafe.ContentType
	return pfx, len(ct) == 7 && ct[:6].Equal(pkcs7)
}

type pkcs12Reader struct {
	out     []finding.Finding
	certs   map[string][]byte // localKeyId → certificate, to name the encrypted keys
	keys    []bagInfo         // encrypted keys
	locked  int               // encrypted or unreadable parts
	nesting int
}

type bagInfo struct{ name, keyID string }

func (r *pkcs12Reader) detail(b bagInfo) string {
	if b.name != "" {
		return fmt.Sprintf("PKCS #12 file, alias %q", b.name)
	}
	return "PKCS #12 file"
}

func scanPKCS12(pfx pfxPDU) []finding.Finding {
	r := &pkcs12Reader{certs: map[string][]byte{}}
	var parts []contentInfo
	if !pfx.AuthSafe.ContentType.Equal(oidData) || !unwrapOctets(pfx.AuthSafe.Content, &parts) {
		// Public-key integrity mode (signedData), which pqinventory doesn't read.
		return []finding.Finding{lockedKeystore("PKCS #12 file", "pqinventory can't read this PKCS #12 file's structure, so the algorithms of its keys are unknown.")}
	}
	for _, ci := range parts {
		var bags []safeBag
		if !ci.ContentType.Equal(oidData) || !unwrapOctets(ci.Content, &bags) {
			r.locked++ // encryptedData or envelopedData: needs the password or a key
			continue
		}
		r.readBags(bags)
	}
	for _, k := range r.keys {
		if der, ok := r.certs[k.keyID]; ok && k.keyID != "" {
			r.out = append(r.out, keyFromCert(der, r.detail(k), "its certificate in the same file"))
		} else {
			r.locked++
		}
	}
	if r.locked > 0 {
		r.out = append(r.out, lockedKeystore("PKCS #12 file", "Password-protected PKCS #12 file: pqinventory can't see which algorithms its locked keys use without the password."))
	}
	return r.out
}

// unwrapOctets decodes a ContentInfo's [0] OCTET STRING content into v.
func unwrapOctets(content asn1.RawValue, v any) bool {
	var octets []byte
	if _, err := asn1.Unmarshal(content.Bytes, &octets); err != nil {
		return false
	}
	_, err := asn1.Unmarshal(octets, v)
	return err == nil
}

func (r *pkcs12Reader) readBags(bags []safeBag) {
	for _, b := range bags {
		info := bagAttributes(b.Attributes)
		switch {
		case b.ID.Equal(oidKeyBag): // an unencrypted PKCS #8 key
			f := parseKey("private-key", b.Value.Bytes, x509.ParsePKCS8PrivateKey, pkcs8Fallback)
			f.Detail = strings.TrimPrefix(f.Detail+", "+r.detail(info), ", ")
			r.out = append(r.out, f)
		case b.ID.Equal(oidShroudedKeyBag):
			r.keys = append(r.keys, info)
		case b.ID.Equal(oidCertBag):
			var cb certBag
			if _, err := asn1.Unmarshal(b.Value.Bytes, &cb); err != nil || !cb.ID.Equal(oidX509Cert) {
				continue // CRLs, SDSI certificates and the like aren't keys
			}
			f := certFromDER(cb.Data)
			f.Notes = append(f.Notes, "in "+r.detail(info))
			r.out = append(r.out, f)
			if info.keyID != "" {
				r.certs[info.keyID] = cb.Data
			}
		case b.ID.Equal(oidSafeContentsBag) && r.nesting < 4:
			var inner []safeBag
			if _, err := asn1.Unmarshal(b.Value.Bytes, &inner); err == nil {
				r.nesting++
				r.readBags(inner)
				r.nesting--
			}
		}
		// Secret and CRL bags hold no public-key cryptography.
	}
}

// bagAttributes reads a bag's friendly name (the alias keytool shows) and
// local key ID (which pairs a key with its certificate).
func bagAttributes(attrs []pkcs12Attribute) bagInfo {
	var b bagInfo
	for _, a := range attrs {
		switch {
		case a.ID.Equal(oidFriendlyName):
			var s asn1.RawValue
			if _, err := asn1.Unmarshal(a.Value.Bytes, &s); err == nil && s.Tag == asn1.TagBMPString {
				b.name = decodeBMP(s.Bytes)
			}
		case a.ID.Equal(oidLocalKeyID):
			var id []byte
			if _, err := asn1.Unmarshal(a.Value.Bytes, &id); err == nil {
				b.keyID = string(id)
			}
		}
	}
	return b
}

// decodeBMP decodes a BMPString (UTF-16, big-endian).
func decodeBMP(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
