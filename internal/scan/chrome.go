package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
)

// Chrome blocks TLS certificate chains to a public root that include a CA
// certificate with an ECDSA P-256 key, whenever it was issued (Chrome Root
// Program, CCADB public list, 4 December 2026). Site certificates' own keys
// aren't affected.
var ChromeP256Block = time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC)

// now is the clock the Chrome rating uses. Tests replace it.
var now = time.Now

func isP256(k any) bool {
	pk, ok := k.(*ecdsa.PublicKey)
	return ok && pk.Curve == elliptic.P256()
}

// PublicIssuer returns the system trust store's root that issued c.
func PublicIssuer(c *x509.Certificate) (RootInfo, bool) {
	r, ok := systemTrust().subject[string(c.RawIssuer)]
	return r, ok
}

// ChromeBlocks says whether Chrome will block TLS chains that include c: a CA
// certificate with a P-256 key, issued by a public root, still valid on the
// day the block starts.
func ChromeBlocks(c *x509.Certificate) bool {
	if !c.IsCA || !isP256(c.PublicKey) || c.NotAfter.Before(ChromeP256Block) {
		return false
	}
	_, ok := PublicIssuer(c)
	return ok
}

// MarkChromeP256 rates a P-256 CA in a public chain: high until Chrome starts
// blocking it, critical after. what names the CA ("this CA", "root CA X").
func MarkChromeP256(f *finding.Finding, what string) {
	date := ChromeP256Block.Format("2 January 2006")
	risk, when := finding.High, "From "+date+", Chrome 164 and later block"
	if !now().Before(ChromeP256Block) {
		risk, when = finding.Critical, "Since "+date+", Chrome blocks"
	}
	if f.Risk < risk {
		f.Notes = append(f.Notes, "rated "+risk.String()+", not "+f.Risk.String()+": an ECDSA P-256 CA in a chain to a public root")
		f.Risk = risk
	}
	f.Reason = "An ECDSA P-256 CA key in a chain to a public root. " + when +
		" TLS chains that include one, whenever the certificates were issued, so sites whose chain goes through " + what +
		" show a certificate error. " + f.Reason
	f.Fix = "Replace the site certificates that chain through " + what +
		" with ones from a CA whose key is P-384 or RSA-3072 or larger, before " + date + ". " + f.Fix
}
