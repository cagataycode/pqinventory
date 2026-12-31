package rules

import (
	"testing"

	"github.com/cagataycode/pqinventory/internal/finding"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		alg  string
		bits int
		use  Usage
		want finding.Risk
	}{
		{"RSA", 1024, AnyUsage, finding.Critical},
		{"RSA", 1024, Signature, finding.Critical}, // broken today, whatever it's used for
		{"RSA", 2048, AnyUsage, finding.High},
		{"RSA", 2048, KeyExchange, finding.High},
		{"RSA", 2048, Signature, finding.Medium},
		{"RSA", 0, AnyUsage, finding.High},
		{"DSA", 2048, Signature, finding.Critical},
		{"ECDSA", 224, AnyUsage, finding.Critical},
		{"ECDSA", 256, AnyUsage, finding.High}, // NIST disallows curves under 384 bits after 2027
		{"Ed25519", 256, Signature, finding.High},
		{"ECDSA", 384, AnyUsage, finding.Medium},
		{"ECDSA", 521, Signature, finding.Medium},
		{"Ed448", 456, Signature, finding.Medium},
		{"ECDSA", 0, AnyUsage, finding.Medium}, // curve unknown
		{"X25519", 256, KeyExchange, finding.High},
		{"ML-KEM-768", 0, AnyUsage, finding.OK},
		{"ML-DSA-65", 0, AnyUsage, finding.OK},
		{"SLH-DSA-SHA2-128s", 0, AnyUsage, finding.OK},
		{"HSS/LMS", 0, Signature, finding.OK},
		{"XMSS", 0, Signature, finding.OK},
		{"XMSS^MT", 0, Signature, finding.OK},
		{"unknown", 0, AnyUsage, finding.Low},
	}
	for _, tt := range tests {
		if got := Classify(tt.alg, tt.bits, tt.use).Risk; got != tt.want {
			t.Errorf("Classify(%s, %d, %d) = %s, want %s", tt.alg, tt.bits, tt.use, got, tt.want)
		}
	}
}
