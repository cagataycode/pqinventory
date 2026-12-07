package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/cagataycode/pqinventory/internal/finding"
)

// selfSigned makes a certificate for key, which signs it.
func selfSigned(t *testing.T, cn string, pub, priv any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	return must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv))
}

// ---------- Java keystores, laid out as OpenJDK's JavaKeyStore writes them ----------

func u32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

func jutf(s string) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) }

func jcert(der []byte) []byte { return cat(jutf("X.509"), u32(len(der)), der) }

func jksKeyEntry(alias string, chain ...[]byte) []byte {
	e := cat(u32(1), jutf(alias), make([]byte, 8), u32(4), []byte("key!"), u32(len(chain)))
	for _, c := range chain {
		e = append(e, jcert(c)...)
	}
	return e
}

func jksCertEntry(alias string, der []byte) []byte {
	return cat(u32(2), jutf(alias), make([]byte, 8), jcert(der))
}

func jks(magic uint32, entries ...[]byte) []byte {
	b := cat(binary.BigEndian.AppendUint32(nil, magic), u32(2), u32(len(entries)))
	for _, e := range entries {
		b = append(b, e...)
	}
	return append(b, make([]byte, 20)...) // integrity hash, which pqinventory doesn't check
}

func TestJavaKeystore(t *testing.T) {
	rsaKey := must(rsa.GenerateKey(rand.Reader, 2048))
	rsaCert := selfSigned(t, "app", &rsaKey.PublicKey, rsaKey)
	ecKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ecCert := selfSigned(t, "partner", &ecKey.PublicKey, ecKey)

	root := t.TempDir()
	// No file extension: the magic number is enough.
	write(t, root, "android/app/release", string(jks(jksMagic, jksKeyEntry("upload", rsaCert), jksCertEntry("partner", ecCert))))
	full := jks(jksMagic, jksKeyEntry("upload", rsaCert))
	write(t, root, "truncated.jks", string(full[:len(full)-200]))
	secret := cat(u32(3), jutf("aes"), make([]byte, 8), []byte{0xac, 0xed, 0, 5}) // a serialized Java object
	write(t, root, "secrets.jceks", string(jks(jceksMagic, jksCertEntry("partner", ecCert), secret)))
	res := must(Run(root, Options{}))

	ks := allByFile(res, "android/app/release")
	if len(ks) != 3 {
		t.Fatalf("keystore: got %d findings, want 3 (key, its certificate, trusted certificate): %+v", len(ks), ks)
	}
	key := ks[0]
	for _, f := range ks {
		if f.Kind == "private-key" {
			key = f
		}
	}
	if key.Kind != "private-key" || key.Algorithm != "RSA" || key.KeyBits != 2048 || key.Risk != finding.High {
		t.Errorf("key = %s %s-%d %s, want private-key RSA-2048 high", key.Kind, key.Algorithm, key.KeyBits, key.Risk)
	}
	if !strings.Contains(key.Detail, `alias "upload"`) || len(key.Notes) == 0 || !strings.Contains(key.Notes[0], "comes from its certificate") {
		t.Errorf("key detail %q notes %v, want the alias and where the algorithm came from", key.Detail, key.Notes)
	}
	var sawEC bool
	for _, f := range ks {
		if f.Kind == "certificate" && f.Algorithm == "ECDSA" {
			sawEC = true
		}
		if f.Kind == "certificate" && f.Algorithm == "RSA" && f.Fingerprint != key.Fingerprint {
			t.Errorf("the key and its certificate should share a fingerprint: %q vs %q", key.Fingerprint, f.Fingerprint)
		}
	}
	if !sawEC {
		t.Error("the trusted ECDSA certificate is missing")
	}

	// A keystore pqinventory can't finish reading still shows up.
	tr := byFile(t, res, "truncated.jks")
	if tr.Kind != "keystore" || tr.Algorithm != "unknown" || !strings.Contains(tr.Reason, "truncated") {
		t.Errorf("truncated keystore = %s %s %q", tr.Kind, tr.Algorithm, tr.Reason)
	}
	sec := allByFile(res, "secrets.jceks")
	if len(sec) != 2 || sec[0].Kind == sec[1].Kind {
		t.Fatalf("JCEKS: got %+v, want the certificate and a locked-keystore finding", sec)
	}
	for _, f := range sec {
		if f.Kind == "keystore" && !strings.Contains(f.Reason, `entry "aes"`) {
			t.Errorf("JCEKS reason %q should name the entry it stopped at", f.Reason)
		}
	}
}

// ---------- PKCS #12 (RFC 7292) ----------

func explicit0(inner []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
}

func dataContent(v any) contentInfo {
	octets := must(asn1.Marshal(must(asn1.Marshal(v))))
	return contentInfo{ContentType: oidData, Content: explicit0(octets)}
}

func attr(id asn1.ObjectIdentifier, value []byte) pkcs12Attribute {
	return pkcs12Attribute{ID: id, Value: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: value}}
}

func bagAttrs(name string, keyID []byte) []pkcs12Attribute {
	var bmp []byte
	for _, u := range utf16.Encode([]rune(name)) {
		bmp = binary.BigEndian.AppendUint16(bmp, u)
	}
	return []pkcs12Attribute{
		attr(oidFriendlyName, must(asn1.Marshal(asn1.RawValue{Tag: asn1.TagBMPString, Bytes: bmp}))),
		attr(oidLocalKeyID, must(asn1.Marshal(keyID))),
	}
}

func certBagOf(der []byte, attrs []pkcs12Attribute) safeBag {
	cb := must(asn1.Marshal(certBag{ID: oidX509Cert, Data: der}))
	return safeBag{ID: oidCertBag, Value: explicit0(cb), Attributes: attrs}
}

func pfxFile(parts ...contentInfo) []byte {
	return must(asn1.Marshal(pfxPDU{Version: 3, AuthSafe: dataContent(parts)}))
}

func TestPKCS12(t *testing.T) {
	rsaKey := must(rsa.GenerateKey(rand.Reader, 2048))
	rsaCert := selfSigned(t, "server", &rsaKey.PublicKey, rsaKey)
	keyID := []byte{1, 2, 3, 4}
	// EncryptedPrivateKeyInfo: pqinventory only needs to know it's there.
	shrouded := safeBag{ID: oidShroudedKeyBag, Value: explicit0(must(asn1.Marshal([]int{1}))), Attributes: bagAttrs("my server", keyID)}
	encrypted := contentInfo{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}, Content: explicit0(must(asn1.Marshal([]int{0})))}

	ecKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	plainKey := safeBag{ID: oidKeyBag, Value: explicit0(must(x509.MarshalPKCS8PrivateKey(ecKey)))}

	root := t.TempDir()
	// Certificate in the clear, key encrypted: the certificate names the key.
	write(t, root, "certpbe-none.p12", string(pfxFile(dataContent([]safeBag{certBagOf(rsaCert, bagAttrs("my server", keyID)), shrouded}))))
	// OpenSSL's default: certificates encrypted too, so nothing is readable.
	write(t, root, "default.pfx", string(pfxFile(encrypted, dataContent([]safeBag{shrouded}))))
	// Nothing encrypted (openssl pkcs12 -export -keypbe NONE -certpbe NONE), in a nested bag.
	nested := safeBag{ID: oidSafeContentsBag, Value: explicit0(must(asn1.Marshal([]safeBag{plainKey})))}
	write(t, root, "plain.bin", string(pfxFile(dataContent([]safeBag{nested}))))
	// A .p12 pqinventory can't parse (say, BER-encoded) still shows up.
	write(t, root, "ber.p12", "\x30\x80not DER")
	res := must(Run(root, Options{}))

	got := allByFile(res, "certpbe-none.p12")
	if len(got) != 2 {
		t.Fatalf("certpbe-none.p12: got %+v, want the certificate and its key", got)
	}
	for _, f := range got {
		if f.Algorithm != "RSA" || f.KeyBits != 2048 {
			t.Errorf("%s: %s-%d, want RSA-2048", f.Kind, f.Algorithm, f.KeyBits)
		}
		if f.Kind == "private-key" && (f.Risk != finding.High || !strings.Contains(f.Detail, `alias "my server"`)) {
			t.Errorf("key: risk %s detail %q, want high and the alias", f.Risk, f.Detail)
		}
	}

	locked := byFile(t, res, "default.pfx")
	if locked.Kind != "keystore" || locked.Risk != finding.Low || !strings.Contains(locked.Reason, "Password-protected") {
		t.Errorf("default.pfx = %s %s %q, want a low, locked keystore", locked.Kind, locked.Risk, locked.Reason)
	}

	plain := byFile(t, res, "plain.bin")
	if plain.Kind != "private-key" || plain.Algorithm != "ECDSA" || plain.Curve != "P-256" {
		t.Errorf("plain.bin = %s %s %s, want an ECDSA P-256 private key", plain.Kind, plain.Algorithm, plain.Curve)
	}

	ber := byFile(t, res, "ber.p12")
	if ber.Kind != "keystore" || !strings.Contains(ber.Reason, "can't read this keystore format") {
		t.Errorf("ber.p12 = %s %q", ber.Kind, ber.Reason)
	}
}

func TestNotKeystores(t *testing.T) {
	root := t.TempDir()
	// Random binary that starts like DER, and an empty .jks.
	write(t, root, "blob.bin", "\x30\x03\x02\x01\x03")
	write(t, root, "empty.jks", "")
	res := must(Run(root, Options{}))
	if len(res.Findings) != 0 {
		t.Errorf("got %+v, want nothing", res.Findings)
	}
}

func TestEncryptedPEMKeys(t *testing.T) {
	k := must(rsa.GenerateKey(rand.Reader, 2048))
	legacy := pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"},
		Bytes:   x509.MarshalPKCS1PrivateKey(k), // not really encrypted; pqinventory doesn't try to decrypt
	})
	root := t.TempDir()
	write(t, root, "legacy.pem", string(legacy))
	write(t, root, "pkcs8.pem", pemStr("ENCRYPTED PRIVATE KEY", []byte{0x30, 0}))
	res := must(Run(root, Options{}))

	f := byFile(t, res, "legacy.pem")
	if f.Algorithm != "RSA" || f.KeyBits != 0 || f.Risk != finding.High || f.Detail != "encrypted" {
		t.Errorf("legacy.pem = %s-%d %s %q, want RSA (size unknown) high encrypted", f.Algorithm, f.KeyBits, f.Risk, f.Detail)
	}
	if len(f.Notes) == 0 || !strings.Contains(f.Notes[0], "PEM header") {
		t.Errorf("legacy.pem notes = %v, want where the algorithm came from", f.Notes)
	}
	// PKCS #8 hides the algorithm inside the encryption.
	if f := byFile(t, res, "pkcs8.pem"); f.Algorithm != "unknown" || f.Risk != finding.Low {
		t.Errorf("pkcs8.pem = %s %s, want unknown and low", f.Algorithm, f.Risk)
	}
}

func TestSkipsLargeFiles(t *testing.T) {
	root := t.TempDir()
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	key := pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k)))
	write(t, root, "small.pem", key)
	write(t, root, "big/bundle.pem", key+strings.Repeat("#", 4096))
	res := must(Run(root, Options{MaxFileSize: 1024}))
	if len(res.Findings) != 1 || res.Findings[0].File != "small.pem" {
		t.Errorf("findings = %+v, want only small.pem", res.Findings)
	}
	if len(res.Skipped) != 1 || res.Skipped[0] != "big/bundle.pem" || res.MaxFileSize != 1024 {
		t.Errorf("skipped = %v (limit %d), want [big/bundle.pem] (limit 1024)", res.Skipped, res.MaxFileSize)
	}
	if res := must(Run(root, Options{})); res.MaxFileSize != DefaultMaxFileSize || len(res.Skipped) != 0 {
		t.Errorf("default limit: %d, skipped %v", res.MaxFileSize, res.Skipped)
	}
}
