// Package rules decides how risky an algorithm is.
//
// The rules are hard-coded for now; a later milestone moves them into YAML
// files so they can change without a new release.
package rules

import (
	"strings"

	"github.com/cagataycode/pqinventory/internal/finding"
)

// Usage is what a key is used for, when we can tell. It matters because a
// quantum attacker can decrypt recorded key exchanges later, but can't go
// back and forge signatures that were already checked.
type Usage int

const (
	AnyUsage    Usage = iota // unknown, or both
	Signature                // signing only: SSH login keys, CA certificates, ...
	KeyExchange              // key agreement or key transport
)

// Verdict is the risk of one algorithm, why, and what to do about it.
type Verdict struct {
	Risk   finding.Risk
	Reason string
	Fix    string
}

const (
	FixSign = "Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures."
	FixKEM  = "Plan migration to ML-KEM (FIPS 203) for key exchange, ideally hybrid X25519MLKEM768."

	// Code and firmware signing keys: devices and software check these
	// signatures for years, and what checks them may not be updatable.
	ReasonCodeSign = "Signs code or firmware. Verifiers that ship with this algorithm may check it for years and never be updated, " +
		"so signatures forged once it's broken would still be accepted. " +
		"NSA (Dec 2026) asks to move firmware signatures and hardware roots of trust first."
	FixCodeSign = "Plan migration to ML-DSA (FIPS 204), or LMS/XMSS (NIST SP 800-208) or SLH-DSA (FIPS 205) for firmware. " +
		"Check that the devices and verifiers you ship or buy can check the new algorithm before you need it."

	// Your own root CA: every client has to trust a new root before this one can go.
	ReasonRootCA = "Your own root CA, a trust anchor. Every client that trusts it needs a new root installed before it can be replaced, " +
		"so it takes the longest to migrate, and devices may only get one at manufacture."
	FixRootCA = "Plan a post-quantum root (ML-DSA, FIPS 204) and start putting it on clients now, alongside this one, so you can switch when you need to."

	// SmallCurveInterim is the step in between for a curve NIST is dropping early.
	SmallCurveInterim    = "If you can't by the end of 2027, use ECDSA P-384 or RSA-3072 until you can."
	SmallCurveInterimSSH = "If you still need clients or servers older than 10.6 at the end of 2027, replace this key with an ECDSA P-384 one (`ssh-keygen -t ecdsa -b 384`) until you don't."

	reasonSmallCurve = "Signature algorithm broken by a large quantum computer (Shor's algorithm), on a curve under 384 bits. " +
		"NIST deprecated these curves, including P-256 and Ed25519, on 30 December 2026 and disallows signing with them after 2027. " +
		"The US government asks to move off them quickly."

	reasonSign = "Signature algorithm broken by a large quantum computer (Shor's algorithm). Signatures can't be recorded now and broken later, so this is less urgent than key exchange."
	reasonKEX  = "Key exchange broken by a large quantum computer. Traffic recorded today can be decrypted later (harvest-now-decrypt-later)."
)

// SmallCurve says whether a signature algorithm uses an elliptic curve under
// 384 bits that isn't broken today, such as P-256 or Ed25519. NIST disallows
// these after 2027, five years before P-384 and RSA (transition timelines,
// 30 December 2026).
func SmallCurve(alg string, bits int) bool {
	return alg == "Ed25519" || alg == "ECDSA" && bits >= 256 && bits < 384
}

// Classify rates an algorithm. bits is the key size, or 0 when unknown.
func Classify(alg string, bits int, use Usage) Verdict {
	switch {
	case alg == "RSA" && bits > 0 && bits < 2048:
		return Verdict{finding.Critical,
			"RSA under 2048 bits can be broken with classical computers today.",
			"Replace now. " + FixSign + " " + FixKEM}
	case alg == "RSA" && use == Signature:
		return Verdict{finding.Medium, reasonSign, FixSign}
	case alg == "RSA":
		return Verdict{finding.High,
			"RSA is broken by a large quantum computer (Shor's algorithm). RSA keys can also encrypt or transport keys, which exposes recorded traffic to harvest-now-decrypt-later.",
			FixSign + " " + FixKEM}
	case alg == "DSA":
		return Verdict{finding.Critical,
			"DSA is withdrawn (FIPS 186-5) and quantum-vulnerable.",
			"Replace now. " + FixSign}
	case alg == "ECDSA" && bits > 0 && bits < 256:
		return Verdict{finding.Critical,
			"Elliptic curves under 256 bits are below today's minimum strength.",
			"Replace now. " + FixSign}
	case SmallCurve(alg, bits):
		return Verdict{finding.High, reasonSmallCurve, FixSign + " " + SmallCurveInterim}
	case alg == "ECDSA" || alg == "Ed448":
		return Verdict{finding.Medium, reasonSign, FixSign}
	case alg == "X25519" || alg == "X448" || alg == "ECDH":
		return Verdict{finding.High, reasonKEX, FixKEM}
	case strings.HasPrefix(alg, "ML-KEM"):
		return Verdict{finding.OK, "Post-quantum key encapsulation standardized by NIST (FIPS 203).", ""}
	case strings.HasPrefix(alg, "ML-DSA"):
		return Verdict{finding.OK, "Post-quantum signature standardized by NIST (FIPS 204).", ""}
	case strings.HasPrefix(alg, "SLH-DSA"):
		return Verdict{finding.OK, "Hash-based post-quantum signature standardized by NIST (FIPS 205).", ""}
	case alg == "HSS/LMS" || strings.HasPrefix(alg, "XMSS"):
		return Verdict{finding.OK, "Stateful hash-based post-quantum signature (NIST SP 800-208), used for firmware signing. Its state must never be reused.", ""}
	}
	return Verdict{finding.Low, "Unrecognized or unreadable algorithm; check it manually.", ""}
}
