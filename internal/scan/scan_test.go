package scan

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/rules"
)

// Fixtures are generated per test run so no private keys live in the repo.

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func pemStr(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// must panics on error; a panic fails the test that called it.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// spki builds a SubjectPublicKeyInfo for an algorithm Go can't marshal yet.
func spki(t *testing.T, oid asn1.ObjectIdentifier, keyLen int) []byte {
	type alg struct{ OID asn1.ObjectIdentifier }
	return must(asn1.Marshal(struct {
		Alg alg
		Key asn1.BitString
	}{alg{oid}, asn1.BitString{Bytes: make([]byte, keyLen), BitLength: keyLen * 8}}))
}

func buildFixtures(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	rsa1024 := must(rsa.GenerateKey(rand.Reader, 1024))
	legacy := pemStr("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa1024))
	write(t, root, "keys/legacy.pem", legacy)

	rsa2048 := must(rsa.GenerateKey(rand.Reader, 2048))
	serial := int64(0)
	makeCert := func(cn string, notAfter time.Time, ku x509.KeyUsage, isCA bool) string {
		serial++
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              notAfter,
			KeyUsage:              ku,
			IsCA:                  isCA,
			BasicConstraintsValid: isCA,
		}
		return pemStr("CERTIFICATE", must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsa2048.PublicKey, rsa2048)))
	}
	nextYear := time.Now().AddDate(1, 0, 0)
	// RSA that may encrypt (key transport): high.
	write(t, root, "certs/server.crt", makeCert("www.example.test", nextYear, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, false))
	// RSA limited to signing: medium.
	write(t, root, "certs/signing.crt", makeCert("sign.example.test", nextYear, x509.KeyUsageDigitalSignature, false))
	// CA certificates only sign: medium.
	caCert := makeCert("Example Root CA", nextYear, x509.KeyUsageCertSign, true)
	write(t, root, "certs/ca.crt", caCert)
	// Expired: low.
	write(t, root, "certs/old.crt", makeCert("old.example.test", time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), 0, false))
	// A bundle of 10 CA certificates is someone else's to maintain: low.
	write(t, root, "bundle/cacert.pem", strings.Repeat(caCert, caBundleMin))

	ec := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	write(t, root, "keys/ec.pem", pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(ec))))

	x := must(ecdh.X25519().GenerateKey(rand.Reader))
	write(t, root, "keys/x25519.pem", pemStr("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(x.PublicKey()))))

	write(t, root, "keys/mldsa65.pem", pemStr("PUBLIC KEY", spki(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, 1952)))
	write(t, root, "keys/mlkem768.pem", pemStr("PUBLIC KEY", spki(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, 1184)))

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edBlob := cat(sshString([]byte("ssh-ed25519")), sshString(edPub))
	write(t, root, "ssh/id_ed25519.pub", "ssh-ed25519 "+base64.StdEncoding.EncodeToString(edBlob)+" dev@laptop\n")

	rsaBlob := cat(sshString([]byte("ssh-rsa")),
		sshString(big.NewInt(int64(rsa2048.E)).Bytes()),
		sshString(append([]byte{0}, rsa2048.N.Bytes()...)))
	write(t, root, "ssh/authorized_keys", "# team keys\n\nssh-rsa "+base64.StdEncoding.EncodeToString(rsaBlob)+" ops\n")
	write(t, root, "ssh/known_hosts",
		"git.example.test ssh-ed25519 "+base64.StdEncoding.EncodeToString(edBlob)+"\n"+
			"10.0.0.1 ssh-rsa "+base64.StdEncoding.EncodeToString(rsaBlob)+"\n")
	write(t, root, "app/tests/legacy.pem", legacy)

	openssh := cat([]byte(openSSHMagic),
		sshString([]byte("none")), sshString([]byte("none")), sshString(nil),
		binary.BigEndian.AppendUint32(nil, 1),
		sshString(edBlob),
		sshString([]byte("private section, not parsed")))
	write(t, root, "ssh/id_ed25519", pemStr("OPENSSH PRIVATE KEY", openssh))

	ecPub := pemStr("PUBLIC KEY", must(x509.MarshalPKIXPublicKey(&ec.PublicKey)))
	write(t, root, "src/config.go", "package config\n\nconst signingKey = `"+ecPub+"`\n")

	write(t, root, "README.md", "no keys here, just text\n")
	write(t, root, ".gitignore", "# local secrets\nignored/\n")
	write(t, root, "ignored/secret.pem", legacy)
	write(t, root, "node_modules/dep/key.pem", legacy)
	write(t, root, "pyenv-base/pyvenv.cfg", "version = 3.12\n")
	write(t, root, "pyenv-base/lib/certifi/cacert.pem", legacy)
	return root
}

func allByFile(res *Result, file string) []finding.Finding {
	var hits []finding.Finding
	for _, f := range res.Findings {
		if f.File == file {
			hits = append(hits, f)
		}
	}
	return hits
}

func byFile(t *testing.T, res *Result, file string) finding.Finding {
	t.Helper()
	hits := allByFile(res, file)
	if len(hits) != 1 {
		t.Fatalf("%s: got %d findings, want 1: %+v", file, len(hits), hits)
	}
	return hits[0]
}

func TestScanFixtures(t *testing.T) {
	root := buildFixtures(t)
	res := must(Run(root, Options{UseGitignore: true}))

	tests := []struct {
		file, kind, alg string
		bits            int
		risk            finding.Risk
		line            int
		context         string
	}{
		{"keys/legacy.pem", "private-key", "RSA", 1024, finding.Critical, 1, ""},
		{"certs/server.crt", "certificate", "RSA", 2048, finding.High, 1, ""},
		{"certs/signing.crt", "certificate", "RSA", 2048, finding.Medium, 1, ""},
		{"certs/ca.crt", "certificate", "RSA", 2048, finding.High, 1, finding.ContextRootCA}, // self-signed, not in the trust store
		{"certs/old.crt", "certificate", "RSA", 2048, finding.Low, 1, ""},
		{"keys/ec.pem", "private-key", "ECDSA", 256, finding.High, 1, ""},
		{"keys/x25519.pem", "public-key", "X25519", 256, finding.High, 1, ""},
		{"keys/mldsa65.pem", "public-key", "ML-DSA-65", 0, finding.OK, 1, ""},
		{"keys/mlkem768.pem", "public-key", "ML-KEM-768", 0, finding.OK, 1, ""},
		{"ssh/id_ed25519.pub", "ssh-public-key", "Ed25519", 256, finding.High, 1, finding.ContextSSHLogin},
		// SSH keys only sign, so RSA is medium here, not high.
		{"ssh/authorized_keys", "ssh-public-key", "RSA", 2048, finding.Medium, 3, finding.ContextSSHLogin},
		{"ssh/id_ed25519", "ssh-private-key", "Ed25519", 256, finding.High, 1, finding.ContextSSHLogin},
		{"src/config.go", "public-key", "ECDSA", 256, finding.High, 3, ""},
		// Critical RSA-1024, but only in a test folder.
		{"app/tests/legacy.pem", "private-key", "RSA", 1024, finding.Low, 1, finding.ContextTest},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			f := byFile(t, res, tt.file)
			if f.Kind != tt.kind || f.Algorithm != tt.alg || f.KeyBits != tt.bits || f.Risk != tt.risk || f.Line != tt.line || f.Context != tt.context {
				t.Errorf("got kind=%s alg=%s bits=%d risk=%s line=%d context=%q, want kind=%s alg=%s bits=%d risk=%s line=%d context=%q",
					f.Kind, f.Algorithm, f.KeyBits, f.Risk, f.Line, f.Context, tt.kind, tt.alg, tt.bits, tt.risk, tt.line, tt.context)
			}
			if f.ThirdParty {
				t.Errorf("%s should not be third-party", tt.file)
			}
		})
	}

	if got := byFile(t, res, "keys/ec.pem").Curve; got != "P-256" {
		t.Errorf("ec curve = %q, want P-256", got)
	}
	if notes := byFile(t, res, "certs/old.crt").Notes; len(notes) != 1 || !strings.Contains(notes[0], "expired on 2020-01-01") {
		t.Errorf("old cert notes = %v, want expiry note", notes)
	}
	if notes := byFile(t, res, "app/tests/legacy.pem").Notes; len(notes) != 1 || !strings.Contains(notes[0], "rated low, not critical") {
		t.Errorf("test key notes = %v, want a note explaining the lowered rating", notes)
	}

	// A small curve is high, but an SSH key still gets the SSH advice.
	if f := byFile(t, res, "ssh/id_ed25519"); !strings.HasPrefix(f.Fix, sshLoginFix) || !strings.Contains(f.Fix, "ECDSA P-384") {
		t.Errorf("id_ed25519 fix = %q, want the SSH advice and the P-384 step", f.Fix)
	}

	// The private key and its .pub are the same key, as ssh-keygen -l would say.
	if a, b := byFile(t, res, "ssh/id_ed25519").Fingerprint, byFile(t, res, "ssh/id_ed25519.pub").Fingerprint; a == "" || a != b {
		t.Errorf("fingerprints differ: %q vs %q", a, b)
	}

	// Third-party keys: low, and marked as someone else's.
	thirdParty := map[string]int{"ssh/known_hosts": 2, "bundle/cacert.pem": caBundleMin}
	for file, want := range thirdParty {
		hits := allByFile(res, file)
		if len(hits) != want {
			t.Errorf("%s: got %d findings, want %d", file, len(hits), want)
		}
		for _, f := range hits {
			if !f.ThirdParty || f.Risk != finding.Low {
				t.Errorf("%s:%d: third_party=%v risk=%s, want third-party and low", file, f.Line, f.ThirdParty, f.Risk)
			}
		}
	}

	want := len(tests) + 2 + caBundleMin
	if len(res.Findings) != want {
		t.Errorf("got %d findings, want %d (ignored/, node_modules/ and virtualenvs must be skipped)", len(res.Findings), want)
	}
	if res.Findings[0].Risk != finding.Critical {
		t.Errorf("findings not sorted by risk: first is %s", res.Findings[0].Risk)
	}
}

func TestKeysEmbeddedInCode(t *testing.T) {
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	pemKey := strings.TrimSuffix(pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k))), "\n")
	escaped := strings.ReplaceAll(pemKey, "\n", `\n`)

	cases := map[string]struct {
		content string
		line    int
	}{
		// Text right after the END marker, on the same line.
		"go raw string": {"package x\n\nconst key = `" + pemKey + "`\n", 3},
		"js template":   {"// keys\nexport const key = `\n" + pemKey + "`;\n", 3},
		"python string": {"KEY = \"\"\"" + pemKey + "\"\"\"\n", 1},
		// One line with escaped newlines.
		"json":         {`{"name": "svc", "private_key": "` + escaped + `\n"}` + "\n", 1},
		".env":         {"DEBUG=1\nPRIVATE_KEY=\"" + escaped + "\"\n", 2},
		"two in a row": {pemKey + "` + `" + pemKey + "`", 1},
	}
	for name, tc := range cases {
		fs := scanBytes("file", []byte(tc.content))
		want := 1
		if name == "two in a row" {
			want = 2
		}
		if len(fs) != want {
			t.Errorf("%s: got %d findings, want %d", name, len(fs), want)
			continue
		}
		if fs[0].Algorithm != "ECDSA" || fs[0].Line != tc.line {
			t.Errorf("%s: got alg=%s line=%d, want ECDSA on line %d", name, fs[0].Algorithm, fs[0].Line, tc.line)
		}
	}
}

func TestIsTestFile(t *testing.T) {
	tests := map[string]bool{
		// Test files
		"env.spec.ts": true, "app.test.js": true, "Button.test.tsx": true,
		"app.e2e-spec.ts": true, "login.cy.ts": true, "scan_test.go": true,
		"test_keys.py": true, "keys_test.py": true, "conftest.py": true, "tests.py": true,
		"user_spec.rb": true, "cache_test.exs": true,
		"KeyStoreTest.java": true, "KeyStoreTests.cs": true, "KeyStoreSpec.groovy": true,
		"KeyStoreIT.java": true, "TLSTests.swift": true, "ConfigTest.php": true,
		// Not test files
		"env.ts": false, "contest.py": false, "latest.go": false, "Contest.java": false,
		"Latest.kt": false, "EDIT.java": false, "Test.java": false, "policy.ts": false,
		"OpenApiSpec.ts": false, "attestation.go": false, "testing.go": false,
		"test.pem": false, "test-key.pem": false, "api-spec.yaml": false, "app.test.json": false,
	}
	for name, want := range tests {
		if got := isTestFile(name); got != want {
			t.Errorf("isTestFile(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestKeyInTestFile(t *testing.T) {
	root := t.TempDir()
	k := must(rsa.GenerateKey(rand.Reader, 1024))
	key := strings.ReplaceAll(pemStr("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), "\n", `\n`)
	src := "const fake = \"" + key + "\";\n"
	write(t, root, "src/config/env.spec.ts", src)
	write(t, root, "src/config/env.ts", src)

	res := must(Run(root, Options{}))
	f := byFile(t, res, "src/config/env.spec.ts")
	if f.Risk != finding.Low || f.Context != finding.ContextTest {
		t.Errorf("env.spec.ts: got %s/%q, want low/test", f.Risk, f.Context)
	}
	if len(f.Notes) != 1 || !strings.Contains(f.Notes[0], "rated low, not critical: in a test file") {
		t.Errorf("env.spec.ts notes = %q", f.Notes)
	}
	if f := byFile(t, res, "src/config/env.ts"); f.Risk != finding.Critical || f.Context != finding.ContextGeneral {
		t.Errorf("env.ts: got %s/%q, want critical with no context", f.Risk, f.Context)
	}
}

// testTrust stands in for the system trust store, so tests don't depend on the
// machine they run on.
var testTrust = trustStore{roots: map[string]bool{}, subject: map[string]RootInfo{}, file: "test-trust-store.pem"}

func TestMain(m *testing.M) {
	systemTrust = func() trustStore { return testTrust }
	os.Exit(m.Run())
}

func TestRootCAs(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)) } // medium unless its context says otherwise
	keyPEM := func(k *ecdsa.PrivateKey) string { return pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(k))) }
	serial := int64(0)
	// makeCert issues a certificate for key, signed by parent (self-signed if parent is nil).
	makeCert := func(cn string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool, notAfter time.Time) (*x509.Certificate, string) {
		serial++
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			IsCA:                  isCA,
			BasicConstraintsValid: isCA,
		}
		if isCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der := must(x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey))
		return must(x509.ParseCertificate(der)), pemStr("CERTIFICATE", der)
	}
	nextYear := time.Now().AddDate(1, 0, 0)
	expired := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

	root := t.TempDir()
	caKey, oldKey, combinedKey, pubKey, v1Key, leafKey := newKey(), newKey(), newKey(), newKey(), newKey(), newKey()
	ca, caPEM := makeCert("Example Corp Root CA", caKey, nil, nil, true, nextYear)
	_, interPEM := makeCert("Example Corp Issuing CA", newKey(), ca, caKey, true, nextYear)
	_, oldPEM := makeCert("Old Root CA", oldKey, nil, nil, true, expired)
	_, combinedPEM := makeCert("Cluster CA", combinedKey, nil, nil, true, nextYear)
	pub, pubPEM := makeCert("Public Root CA", pubKey, nil, nil, true, nextYear)
	v1, v1PEM := makeCert("Old Public Root", v1Key, nil, nil, false, nextYear) // no CA flag, like old v1 roots
	_, leafPEM := makeCert("dev.example.test", leafKey, nil, nil, false, nextYear)

	testTrust.roots = map[string]bool{
		fingerprint(pub.RawSubjectPublicKeyInfo): true,
		fingerprint(v1.RawSubjectPublicKeyInfo):  true,
	}
	t.Cleanup(func() { testTrust.roots = map[string]bool{} })

	_, smallPEM := makeCert("P-256 Root CA", must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), nil, nil, true, nextYear)

	write(t, root, "small/ca.crt", smallPEM)
	write(t, root, "pki/ca.crt", caPEM)
	write(t, root, "pki/private/ca.key", keyPEM(caKey))
	write(t, root, "pki/issuing.crt", interPEM)
	write(t, root, "pki/old-ca.crt", oldPEM)
	write(t, root, "pki/old-ca.key", keyPEM(oldKey))
	write(t, root, "cluster/ca.pem", combinedPEM+keyPEM(combinedKey))
	write(t, root, "firmware/certs/PublicRootCA.pem", pubPEM)
	write(t, root, "firmware/certs/OldPublicRoot.pem", v1PEM)
	write(t, root, "dev/selfsigned.crt", leafPEM)

	res := must(Run(root, Options{}))
	tests := []struct {
		file       string
		kind       string
		risk       finding.Risk
		context    string
		thirdParty bool
		note       string // part of the last note
	}{
		{"pki/ca.crt", "certificate", finding.High, finding.ContextRootCA, false,
			"rated high, not medium: treated as your own root CA because it's self-signed and not in the system trust store (test-trust-store.pem)"},
		{"pki/private/ca.key", "private-key", finding.High, finding.ContextRootCA, false,
			"rated high, not medium: treated as your own root CA because it's the key of the certificate in pki/ca.crt"},
		{"pki/issuing.crt", "certificate", finding.Medium, finding.ContextGeneral, false, ""},
		{"pki/old-ca.crt", "certificate", finding.Low, finding.ContextRootCA, false, "treated as your own root CA"},
		{"pki/old-ca.key", "private-key", finding.Medium, finding.ContextGeneral, false, ""}, // its certificate expired
		{"firmware/certs/PublicRootCA.pem", "certificate", finding.Low, finding.ContextPublic, true, "found in the system trust store, test-trust-store.pem"},
		{"firmware/certs/OldPublicRoot.pem", "certificate", finding.Low, finding.ContextPublic, true, "found in the system trust store"},
		{"dev/selfsigned.crt", "certificate", finding.Medium, finding.ContextGeneral, false, ""},
	}
	for _, tt := range tests {
		f := byFile(t, res, tt.file)
		if f.Kind != tt.kind || f.Risk != tt.risk || f.Context != tt.context || f.ThirdParty != tt.thirdParty {
			t.Errorf("%s: got %s/%s/%q/third-party=%v, want %s/%s/%q/third-party=%v",
				tt.file, f.Kind, f.Risk, f.Context, f.ThirdParty, tt.kind, tt.risk, tt.context, tt.thirdParty)
		}
		if tt.note == "" {
			if len(f.Notes) != 0 {
				t.Errorf("%s: unexpected notes %q", tt.file, f.Notes)
			}
		} else if len(f.Notes) == 0 || !strings.Contains(f.Notes[len(f.Notes)-1], tt.note) {
			t.Errorf("%s: notes %q, want one containing %q", tt.file, f.Notes, tt.note)
		}
	}
	for _, f := range allByFile(res, "cluster/ca.pem") {
		if f.Risk != finding.High || f.Context != finding.ContextRootCA {
			t.Errorf("cluster/ca.pem %s: got %s/%q, want high/root-ca", f.Kind, f.Risk, f.Context)
		}
	}

	// A P-256 root is urgent twice: it's a trust anchor, and NIST drops the curve early.
	if f := byFile(t, res, "small/ca.crt"); f.Risk != finding.High || f.Context != finding.ContextRootCA ||
		!strings.HasPrefix(f.Reason, rules.ReasonRootCA) || !strings.Contains(f.Reason, "disallows signing with them after 2027") ||
		f.Fix != rules.FixRootCA+" "+rules.SmallCurveInterim {
		t.Errorf("small/ca.crt: got %s/%q, reason %q, fix %q", f.Risk, f.Context, f.Reason, f.Fix)
	}

	// Without a trust store, a public root can't be told from your own: no rating change.
	testTrust.file = ""
	t.Cleanup(func() { testTrust.file = "test-trust-store.pem" })
	res = must(Run(filepath.Join(root, "pki", "ca.crt"), Options{}))
	if f := res.Findings[0]; f.Risk != finding.Medium || f.Context != finding.ContextGeneral || !strings.Contains(f.Notes[0], "no system trust store") {
		t.Errorf("no trust store: got %s/%q notes=%q, want medium, no context, a note", f.Risk, f.Context, f.Notes)
	}
}

func TestLoadTrustStore(t *testing.T) {
	dir := t.TempDir()
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "R"}, NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k))
	store := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(store, []byte("# roots\n"+pemStr("CERTIFICATE", der)), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := loadTrustStore([]string{filepath.Join(dir, "missing.pem"), store})
	c := must(x509.ParseCertificate(der))
	if ts.file != store || len(ts.roots) != 1 || !ts.roots[fingerprint(c.RawSubjectPublicKeyInfo)] {
		t.Errorf("got file=%q roots=%d, want %q with the root's fingerprint", ts.file, len(ts.roots), store)
	}
	if ts := loadTrustStore([]string{filepath.Join(dir, "missing.pem")}); ts.file != "" {
		t.Errorf("missing store: got file %q, want none", ts.file)
	}
}

func TestSigningFile(t *testing.T) {
	tests := map[string]bool{
		// Signing keys by name
		"linux/certs/signing_key.pem": true, "linux/certs/signing_key.x509": true,
		"build/target/product/security/platform.pk8": true, "security/releasekey.x509.pem": true,
		"bootloader/mcuboot/root-rsa-2048.pem": true, "root-ec-p256.pem": true, "root-ed25519-pub.pem": true,
		"/usr/share/secureboot/keys/PK/PK.key": true, "sbctl/keys/db/db.crt": true, "efi/KEK.pem": true,
		"firmware-signing.pem": true, "fw_sign_key.pem": true, "secure_boot_signing_key.pem": true,
		"CodeSigning.cer": true, "codesign.crt": true, "cosign.pub": true, "release-signer.pem": true,
		// Not signing keys
		"root-x25519.pem": false, "config/db.key": false, "PK.pem": false, "jwt_signing_key.pem": false,
		"signing.crt": false, "firmware-update-server.crt": false, "server.key": false, "codes.pem": false,
	}
	for name, want := range tests {
		if got := signingFile(name) != ""; got != want {
			t.Errorf("signingFile(%q) = %q, want signing=%v", name, signingFile(name), want)
		}
	}
}

func TestCodeSigning(t *testing.T) {
	root := t.TempDir()
	ec := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)) // medium unless its context says otherwise
	rsaKey := must(rsa.GenerateKey(rand.Reader, 2048))
	nextYear := time.Now().AddDate(1, 0, 0)
	cert := func(notAfter time.Time, ku x509.KeyUsage, eku ...x509.ExtKeyUsage) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Example Code Signing"},
			NotBefore:    time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     notAfter,
			KeyUsage:     ku,
			ExtKeyUsage:  eku,
		}
		return pemStr("CERTIFICATE", must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ec.PublicKey, ec)))
	}
	signCert := cert(nextYear, x509.KeyUsageDigitalSignature, x509.ExtKeyUsageCodeSigning)
	ecKey := pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(ec)))
	rsaPEM := pemStr("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey))

	write(t, root, "certs/developer.crt", signCert)
	write(t, root, "certs/developer-with-key.pem", signCert+ecKey)
	write(t, root, "certs/expired-developer.crt", cert(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), x509.KeyUsageDigitalSignature, x509.ExtKeyUsageCodeSigning))
	write(t, root, "certs/driver.crt", cert(nextYear, x509.KeyUsageDigitalSignature, x509.ExtKeyUsageMicrosoftKernelCodeSigning))
	write(t, root, "bundle/cacert.pem", strings.Repeat(signCert, caBundleMin))
	write(t, root, "firmware/secure_boot_signing_key.pem", rsaPEM)
	write(t, root, "firmware/fw_sign_legacy.pem", pemStr("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(must(rsa.GenerateKey(rand.Reader, 1024)))))
	write(t, root, "android/security/platform.pk8", string(must(x509.MarshalPKCS8PrivateKey(rsaKey))))
	write(t, root, "tests/firmware-signing.pem", ecKey)
	write(t, root, "keys/jwt_signing_key.pem", pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))))))
	write(t, root, "mcuboot/root-ec-p256.pem", pemStr("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))))))
	write(t, root, "keys/firmware-signing-lms.pem", pemStr("PUBLIC KEY", spki(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}, 60)))

	res := must(Run(root, Options{}))
	tests := []struct {
		file    string
		kind    string
		risk    finding.Risk
		context string
		note    string // part of the last note
	}{
		{"certs/developer.crt", "certificate", finding.High, finding.ContextSigning, "rated high, not medium: treated as a code or firmware signing key because the certificate allows code signing"},
		{"certs/expired-developer.crt", "certificate", finding.Low, finding.ContextSigning, "because the certificate allows code signing"},
		{"certs/driver.crt", "certificate", finding.High, finding.ContextSigning, "because the certificate allows code signing"},
		{"firmware/secure_boot_signing_key.pem", "private-key", finding.High, finding.ContextSigning, "because of its file name, secure_boot_signing_key.pem"},
		{"firmware/fw_sign_legacy.pem", "private-key", finding.Critical, finding.ContextSigning, "because of its file name"},
		{"android/security/platform.pk8", "private-key", finding.High, finding.ContextSigning, "platform.pk8 uses Android's signing key format"},
		{"mcuboot/root-ec-p256.pem", "private-key", finding.High, finding.ContextSigning, "treated as a code or firmware signing key because root-ec-p256.pem"},
		{"tests/firmware-signing.pem", "private-key", finding.Low, finding.ContextSigning, "rated low, not high: in a test folder"},
		{"keys/jwt_signing_key.pem", "private-key", finding.Medium, finding.ContextGeneral, ""},
		{"keys/firmware-signing-lms.pem", "public-key", finding.OK, finding.ContextSigning, "because of its file name"},
	}
	for _, tt := range tests {
		f := byFile(t, res, tt.file)
		if f.Kind != tt.kind || f.Risk != tt.risk || f.Context != tt.context {
			t.Errorf("%s: got %s/%s/%q, want %s/%s/%q", tt.file, f.Kind, f.Risk, f.Context, tt.kind, tt.risk, tt.context)
		}
		if tt.note == "" {
			if len(f.Notes) != 0 {
				t.Errorf("%s: unexpected notes %q", tt.file, f.Notes)
			}
		} else if len(f.Notes) == 0 || !strings.Contains(f.Notes[len(f.Notes)-1], tt.note) {
			t.Errorf("%s: notes %q, want one containing %q", tt.file, f.Notes, tt.note)
		}
	}

	// The key beside a code-signing certificate signs code too.
	both := allByFile(res, "certs/developer-with-key.pem")
	if len(both) != 2 {
		t.Fatalf("developer-with-key.pem: got %d findings, want 2", len(both))
	}
	for _, f := range both {
		if f.Risk != finding.High || f.Context != finding.ContextSigning {
			t.Errorf("developer-with-key.pem %s: got %s/%q, want high/code-signing", f.Kind, f.Risk, f.Context)
		}
	}
	// High because it signs, so the reason must say that, not "may also encrypt".
	if f := byFile(t, res, "firmware/secure_boot_signing_key.pem"); !strings.HasPrefix(f.Reason, "Signs code or firmware") {
		t.Errorf("secure_boot_signing_key.pem reason = %q", f.Reason)
	}
	// Urgent twice: it signs firmware, and NIST drops the curve early.
	if f := byFile(t, res, "mcuboot/root-ec-p256.pem"); !strings.HasPrefix(f.Reason, rules.ReasonCodeSign) ||
		!strings.Contains(f.Reason, "disallows signing with them after 2027") || f.Fix != rules.FixCodeSign+" "+rules.SmallCurveInterim {
		t.Errorf("root-ec-p256.pem: reason %q, fix %q", f.Reason, f.Fix)
	}
	if f := byFile(t, res, "keys/firmware-signing-lms.pem"); f.Algorithm != "HSS/LMS" {
		t.Errorf("firmware-signing-lms.pem algorithm = %q, want HSS/LMS", f.Algorithm)
	}
	// A CA bundle is someone else's, even if its certificates sign code.
	for _, f := range allByFile(res, "bundle/cacert.pem") {
		if f.Risk != finding.Low || f.Context != finding.ContextCABundle {
			t.Fatalf("bundle: got %s/%q, want low/ca-bundle", f.Risk, f.Context)
		}
	}
}

func TestCertificateGoRejects(t *testing.T) {
	// Some real root CAs have negative serial numbers, which Go refuses to parse.
	// Build one by patching serial 1 to -1 (the signature breaks, which the scanner doesn't check).
	k := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().AddDate(1, 0, 0)}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k))
	version, serial := []byte{0xa0, 0x03, 0x02, 0x01, 0x02}, []byte{0x02, 0x01}
	bad := bytes.Replace(der, cat(version, serial, []byte{0x01}), cat(version, serial, []byte{0xff}), 1)
	if bytes.Equal(bad, der) {
		t.Fatal("test setup: serial not found")
	}
	if _, err := x509.ParseCertificate(bad); err == nil {
		t.Fatal("test setup: Go accepted the negative serial")
	}

	for name, data := range map[string][]byte{"root.pem": []byte(pemStr("CERTIFICATE", bad)), "root.der": bad} {
		fs := scanBytes(name, data)
		if len(fs) != 1 || fs[0].Algorithm != "ECDSA" || fs[0].Curve != "P-384" || len(fs[0].Notes) != 1 {
			t.Errorf("%s: got %+v", name, fs)
		}
	}
}

func TestCriticalHostKeyStaysCritical(t *testing.T) {
	// A classically broken host key is a real risk to you (spoofed server), even though it's not your key.
	k := must(rsa.GenerateKey(rand.Reader, 1024))
	blob := cat(sshString([]byte("ssh-rsa")), sshString(big.NewInt(int64(k.E)).Bytes()), sshString(append([]byte{0}, k.N.Bytes()...)))
	fs := scanBytes("known_hosts", []byte("old.example.test ssh-rsa "+base64.StdEncoding.EncodeToString(blob)+"\n"))
	if len(fs) != 1 || fs[0].Risk != finding.Critical || !fs[0].ThirdParty {
		t.Fatalf("got %+v", fs)
	}
}

func TestScanWithoutGitignore(t *testing.T) {
	root := buildFixtures(t)
	res := must(Run(root, Options{UseGitignore: false}))
	byFile(t, res, "ignored/secret.pem")
	for _, f := range res.Findings {
		if strings.HasPrefix(f.File, "node_modules/") || strings.HasPrefix(f.File, "pyenv-base/") {
			t.Errorf("dependency folders should always be skipped, found %s", f.File)
		}
	}
}

func TestGitignoredAreListed(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", ".env\ndist/\nnode_modules/\nenv/\n")
	write(t, root, ".env", "SECRET=1\n")
	write(t, root, "app/.env", "SECRET=2\n")
	write(t, root, "dist/bundle.js", "x\n")
	write(t, root, "node_modules/dep/index.js", "x\n")   // always skipped
	write(t, root, "env/pyvenv.cfg", "version = 3.12\n") // a virtualenv: always skipped
	write(t, root, "main.go", "package main\n")

	res := must(Run(root, Options{UseGitignore: true}))
	want := []string{".env", "app/.env", "dist/"}
	if strings.Join(res.Gitignored, " ") != strings.Join(want, " ") {
		t.Errorf("Gitignored = %v, want %v", res.Gitignored, want)
	}
	if res.FilesScanned != 2 { // .gitignore and main.go
		t.Errorf("FilesScanned = %d, want 2", res.FilesScanned)
	}

	res = must(Run(root, Options{UseGitignore: false}))
	if len(res.Gitignored) != 0 {
		t.Errorf("with --no-gitignore nothing is gitignored, got %v", res.Gitignored)
	}
}

func TestDERCertificate(t *testing.T) {
	ec := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotAfter: time.Now().Add(time.Hour)}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ec.PublicKey, ec))
	fs := scanBytes("site.cer", der)
	if len(fs) != 1 || fs[0].Algorithm != "ECDSA" || fs[0].Curve != "P-384" {
		t.Fatalf("got %+v", fs)
	}
}

func TestRealMLDSAKey(t *testing.T) {
	k := must(mldsa.GenerateKey(mldsa.MLDSA44()))
	der := must(x509.MarshalPKCS8PrivateKey(k))
	fs := scanBytes("pq.pem", []byte(pemStr("PRIVATE KEY", der)))
	if len(fs) != 1 || fs[0].Algorithm != "ML-DSA-44" || fs[0].Risk != finding.OK {
		t.Fatalf("got %+v", fs)
	}
}

func TestOpenSSHPostQuantumKeys(t *testing.T) {
	for typ, want := range map[string]string{
		"ssh-mldsa44-ed25519":             "ML-DSA-44",
		"ssh-mldsa44-ed25519@openssh.com": "ML-DSA", // experimental, OpenSSH 10.4-10.5
	} {
		blob := cat(sshString([]byte(typ)), sshString(make([]byte, 1312+32)))
		line := typ + " " + base64.StdEncoding.EncodeToString(blob) + " me@laptop\n"
		fs := scanBytes("id_mldsa44_ed25519.pub", []byte(line))
		if len(fs) != 1 || fs[0].Algorithm != want || fs[0].Risk != finding.OK {
			t.Errorf("%s: got %+v", typ, fs)
		}
	}
}

func TestIgnoresNonKeys(t *testing.T) {
	cases := map[string]string{
		"notes.txt":  "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n",
		"broken.pem": "-----BEGIN CERTIFICATE\nnot really\n",
		"fake.pub":   "ssh-rsa AAAAnotbase64!! hello\n",
		"random.der": "\x00\x01\x02 not asn1",
	}
	for name, content := range cases {
		if fs := scanBytes(name, []byte(content)); len(fs) != 0 {
			t.Errorf("%s: expected no findings, got %+v", name, fs)
		}
	}
}
