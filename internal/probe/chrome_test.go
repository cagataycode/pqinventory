package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/scan"
)

// publicRoot and publicRootKey are a P-256 root put in the trust store that
// TestMain points pqinventory at, so tests don't depend on the machine's roots.
var (
	publicRootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	publicRoot       *x509.Certificate
)

func TestMain(m *testing.M) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Test Public Root"},
		NotAfter: scan.ChromeP256Block.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &publicRootKey.PublicKey, publicRootKey)
	if err != nil {
		panic(err)
	}
	publicRoot, _ = x509.ParseCertificate(der)
	dir, err := os.MkdirTemp("", "pqinventory-probe")
	if err != nil {
		panic(err)
	}
	store := filepath.Join(dir, "roots.pem")
	if err := os.WriteFile(store, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		panic(err)
	}
	os.Setenv("SSL_CERT_FILE", store)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestProbeTLSChromeP256Chain(t *testing.T) {
	interKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "Test P-256 Issuing CA"},
		NotAfter: scan.ChromeP256Block.AddDate(2, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	interDER := must(x509.CreateCertificate(rand.Reader, interTmpl, publicRoot, &interKey.PublicKey, publicRootKey))
	inter := must(x509.ParseCertificate(interDER))

	leafKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(12), Subject: pkix.Name{CommonName: "server.test"},
		NotAfter: time.Now().AddDate(0, 3, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER := must(x509.CreateCertificate(rand.Reader, leafTmpl, inter, &leafKey.PublicKey, interKey))

	addr := tlsServerWith(t, tls.Certificate{Certificate: [][]byte{leafDER, interDER}, PrivateKey: leafKey})
	fs, err := probeTLS(t.Context(), target(t, "tls", addr), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		if f.Kind != "certificate" {
			continue
		}
		got = append(got, f.Risk.String()+" "+f.Detail)
		if strings.Contains(f.Detail, "server.test") && (f.Risk != finding.High || strings.Contains(f.Reason, "Chrome")) {
			t.Errorf("site certificate: got %s, want high, but not because of Chrome (site keys aren't blocked): %s", f.Risk, f.Reason)
		}
		if !strings.Contains(f.Detail, "server.test") &&
			(f.Risk != finding.High || f.Context != finding.ContextTLS || !strings.Contains(f.Reason, "Chrome")) {
			t.Errorf("%s: got %s/%q, reason %q", f.Detail, f.Risk, f.Context, f.Reason)
		}
	}
	if len(got) != 3 || !strings.Contains(strings.Join(got, "|"), "sent in the server's chain") ||
		!strings.Contains(strings.Join(got, "|"), "root CA Test Public Root") {
		t.Errorf("want the site certificate, the issuing CA and the root, got %q", got)
	}

	// The usual test server's chain isn't public: no extra findings.
	fs, err = probeTLS(t.Context(), target(t, "tls", tlsServer(t, &tls.Config{})), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(fs); n != 2 {
		t.Errorf("private chain: got %d findings, want 2: %+v", n, fs)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
