package scan

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
)

func TestChromeP256CA(t *testing.T) {
	serial := int64(100)
	issue := func(cn string, curve elliptic.Curve, parent *x509.Certificate, parentKey crypto.Signer, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
		serial++
		k := must(ecdsa.GenerateKey(curve, rand.Reader))
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: notAfter,
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent, parentKey = tmpl, k
		}
		return must(x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, tmpl, parent, &k.PublicKey, parentKey)))), k
	}
	later := ChromeP256Block.AddDate(3, 0, 0)

	public, publicKey := issue("Public Root", elliptic.P384(), nil, nil, later.AddDate(10, 0, 0))
	private, privateKey := issue("Corp Root", elliptic.P384(), nil, nil, later)
	testTrust.subject = map[string]RootInfo{string(public.RawSubject): {"Public Root", false}}
	t.Cleanup(func() { testTrust.subject = map[string]RootInfo{} })

	blocked, _ := issue("Public P-256 CA", elliptic.P256(), public, publicKey, later)
	p384, _ := issue("Public P-384 CA", elliptic.P384(), public, publicKey, later)
	ends, _ := issue("Public CA ending soon", elliptic.P256(), public, publicKey, ChromeP256Block.AddDate(0, 0, -1))
	corp, _ := issue("Corp P-256 CA", elliptic.P256(), private, privateKey, later)

	for _, tt := range []struct {
		c      *x509.Certificate
		risk   finding.Risk
		chrome bool // the reason names Chrome's block
	}{
		{blocked, finding.High, true},
		{p384, finding.Medium, false},
		{ends, finding.High, false}, // expires before the block starts
		{corp, finding.High, false}, // Chrome's rule is for chains to public roots only
	} {
		f := certFinding(tt.c)
		if f.Risk != tt.risk || strings.Contains(f.Reason, "Chrome") != tt.chrome {
			t.Errorf("%s: got %s, want %s, Chrome in the reason = %v (%s)", tt.c.Subject.CommonName, f.Risk, tt.risk, tt.chrome, f.Reason)
		}
	}
	f := certFinding(blocked)
	if !strings.Contains(f.Reason, "From 15 March 2027, Chrome 164") || !strings.Contains(f.Fix, "P-384 or RSA-3072") {
		t.Errorf("reason %q, fix %q", f.Reason, f.Fix)
	}

	now = func() time.Time { return ChromeP256Block }
	t.Cleanup(func() { now = time.Now })
	if f := certFinding(blocked); f.Risk != finding.Critical || !strings.Contains(f.Reason, "Since 15 March 2027") {
		t.Errorf("after the block: got %s, %q", f.Risk, f.Reason)
	}
}
