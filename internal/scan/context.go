package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/cagataycode/pqinventory/internal/finding"
	"github.com/cagataycode/pqinventory/internal/rules"
)

// The same algorithm matters more or less depending on where it is.
// applyContext adjusts each finding of one file for that.

// caBundleMin is how many certificates make a file a CA bundle
// (e.g. certifi's cacert.pem or /etc/ssl/cert.pem) rather than a chain.
const caBundleMin = 10

var knownHostsFiles = map[string]bool{"known_hosts": true, "known_hosts2": true}

var testDirs = map[string]bool{
	"test": true, "tests": true, "testdata": true, "__tests__": true,
	"fixture": true, "fixtures": true, "spec": true, "specs": true, "mocks": true,
}

const sshLoginFix = "OpenSSH 10.6 (Oct 2026) added a post-quantum key type, ssh-mldsa44-ed25519 (ML-DSA-44 with Ed25519). " +
	"Make one with `ssh-keygen -t mldsa44-ed25519`, add it to authorized_keys beside this key, and retire this key once every client and server you use runs OpenSSH 10.6 or later. " +
	"Key exchange matters more: check that `ssh -G <host> | grep kexalgorithms` lists mlkem768x25519-sha256 first (default since OpenSSH 10.0)."

func applyContext(name string, fs []finding.Finding) {
	name = filepath.ToSlash(name)
	base := name[strings.LastIndex(name, "/")+1:]

	certs := 0
	for _, f := range fs {
		if f.Kind == "certificate" {
			certs++
		}
	}
	testWhy := testCode(name)
	signWhy := signingFile(name)
	// A code-signing certificate or your own root CA makes the keys beside it the same.
	sibling := ""
	for _, f := range fs {
		switch {
		case f.Kind != "certificate":
		case f.Context == finding.ContextSigning:
			sibling = f.Context
		case f.Context == finding.ContextRootCA && sibling == "" && systemTrust().file != "":
			sibling = f.Context
		}
	}

	for i := range fs {
		f := &fs[i]
		switch {
		case knownHostsFiles[base] && f.Kind == "ssh-public-key":
			f.Context = finding.ContextSSHHost
			f.ThirdParty = true
			if f.Risk < finding.Critical { // a classically broken host key is still worth knowing about
				f.Risk = finding.Low
				f.Reason = "Host key of a server you connect to. Only the server's owner can migrate it."
				f.Fix = ""
			}
		case f.Kind == "ssh-public-key" || f.Kind == "ssh-private-key":
			f.Context = finding.ContextSSHLogin
			switch {
			case f.Risk == finding.Medium:
				f.Fix = sshLoginFix
			case rules.SmallCurve(f.Algorithm, f.KeyBits):
				f.Fix = sshLoginFix + " " + rules.SmallCurveInterimSSH
			}
		case f.Kind == "certificate" && certs >= caBundleMin:
			f.Context = finding.ContextCABundle
			f.ThirdParty = true
			f.Risk = min(f.Risk, finding.Low)
			f.Reason = fmt.Sprintf("One of %d certificates in a CA bundle. Its maintainer (the OS, browser or library) migrates these.", certs)
			f.Fix = "Keep the bundle up to date."
		case f.Context == finding.ContextPublic: // set by certFinding
			f.ThirdParty = true
			f.Risk = min(f.Risk, finding.Low)
			f.Reason = "A public root CA, also in your system's trust store, copied here. Its owner (the CA) migrates it."
			f.Fix = "When the CA publishes a post-quantum root, ship that too: check that whatever carries this copy (an app, a container image, device firmware) can get new roots."
			f.Notes = append(f.Notes, "found in the system trust store, "+systemTrust().file)
		case f.Context == finding.ContextSigning: // set by certFinding
			markSigning(f, "the certificate allows code signing")
		case signWhy != "":
			markSigning(f, signWhy)
		case sibling == finding.ContextSigning && f.Kind != "certificate":
			markSigning(f, "it's in the same file as a code-signing certificate")
		case f.Context == finding.ContextRootCA: // set by certFinding: self-signed CA, not in the trust store
			if ts := systemTrust(); ts.file != "" {
				markRoot(f, "it's self-signed and not in the system trust store ("+ts.file+")")
			} else {
				f.Context = finding.ContextGeneral
				f.Notes = append(f.Notes, "a self-signed CA, but no system trust store was found to tell a public root from your own")
			}
		case sibling == finding.ContextRootCA && f.Kind != "certificate":
			markRoot(f, "it's in the same file as your own root CA")
		}
		if testWhy != "" {
			if f.Context == finding.ContextGeneral {
				f.Context = finding.ContextTest
			}
			f.CapRisk(finding.Low, testWhy+", so it only matters if it's also used outside tests")
		}
	}
}

// Signatures are normally medium: they can't be recorded now and forged later.
// Small curves are high wherever they are (see rules.SmallCurve). Two other kinds
// are high because they're hard to replace once deployed: keys that sign code or
// firmware (checked for years by verifiers that may never be updated) and your
// own root CAs (every client must trust a new root first).

func markSigning(f *finding.Finding, why string) {
	promote(f, finding.ContextSigning, "a code or firmware signing key", why, rules.ReasonCodeSign, rules.FixCodeSign)
}

func markRoot(f *finding.Finding, why string) {
	promote(f, finding.ContextRootCA, "your own root CA", why, rules.ReasonRootCA, rules.FixRootCA)
}

func promote(f *finding.Finding, context, what, why, reason, fix string) {
	f.Context = context
	note := "treated as " + what + " because " + why
	switch {
	case f.Risk == finding.Medium:
		f.Notes = append(f.Notes, "rated high, not medium: "+note)
		f.Risk, f.Reason, f.Fix = finding.High, reason, fix
	case f.Risk == finding.High && rules.SmallCurve(f.Algorithm, f.KeyBits):
		// Urgent for both reasons, so give both.
		f.Notes = append(f.Notes, note)
		f.Reason = reason + " " + f.Reason
		f.Fix = fix + " " + strings.TrimPrefix(f.Fix, rules.FixSign+" ")
	case f.Risk == finding.High && f.Kind != "certificate":
		// A bare RSA key is high because it might also encrypt; now we know what it does.
		f.Notes = append(f.Notes, note)
		f.Reason, f.Fix = reason, fix
	default: // critical stays critical; expired, unreadable and post-quantum keys keep their rating
		f.Notes = append(f.Notes, note)
	}
}

// linkKeys gives a key the context of a certificate for the same key found in
// another file, so ca.key is rated like ca.crt. Only certificates that were
// rated up count: an expired or test certificate doesn't make its key urgent.
func linkKeys(fs []finding.Finding) {
	type anchor struct{ context, file string }
	anchors := map[string]anchor{}
	for _, f := range fs {
		if f.Kind == "certificate" && f.Fingerprint != "" && f.Risk >= finding.High &&
			(f.Context == finding.ContextSigning || f.Context == finding.ContextRootCA) {
			if _, ok := anchors[f.Fingerprint]; !ok {
				anchors[f.Fingerprint] = anchor{f.Context, f.File}
			}
		}
	}
	for i := range fs {
		f := &fs[i]
		a, ok := anchors[f.Fingerprint]
		if !ok || f.Kind == "certificate" || f.Context != finding.ContextGeneral {
			continue
		}
		why := "it's the key of the certificate in " + a.file
		if a.context == finding.ContextRootCA {
			markRoot(f, why)
		} else {
			markSigning(f, why)
		}
	}
}

// signingFile says which tool's code, firmware or boot signing key a file
// looks like, or returns "" if its name doesn't suggest one.
func signingFile(name string) string {
	parts := strings.Split(name, "/")
	base := parts[len(parts)-1]
	lower := strings.ToLower(base)
	ext := filepath.Ext(lower)
	stem := strings.TrimSuffix(lower, ext)

	switch {
	case lower == "signing_key.pem" || lower == "signing_key.x509":
		return base + " is the Linux kernel's module signing key"
	case ext == ".pk8" || strings.HasSuffix(lower, ".x509.pem"):
		return base + " uses Android's signing key format"
	case mcubootKey.MatchString(lower):
		return base + " is MCUboot's image signing key name"
	case uefiKeys[stem] && keyFileExts[ext] && inUEFIFolder(parts[:len(parts)-1]):
		return base + " is a UEFI Secure Boot key"
	}

	words := strings.FieldsFunc(stem, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	var sign, target bool
	for _, w := range words {
		if signCompounds[w] {
			return "of its file name, " + base
		}
		sign = sign || signWords[w]
		target = target || signTargets[w]
	}
	if sign && target { // firmware-signing.pem, fw_sign_key.pem, secure_boot_signing_key.pem
		return "of its file name, " + base
	}
	return ""
}

var (
	// MCUboot's imgtool keys: root-rsa-2048.pem, root-ec-p256.pem, root-ed25519.pem.
	// root-x25519.pem encrypts images instead, so it isn't matched.
	mcubootKey = regexp.MustCompile(`^root-(rsa-\d+|ec-p\d+|ed25519)(-pkcs8)?(-pub)?\.pem$`)

	// UEFI Secure Boot's platform key, key exchange keys and signature databases,
	// as sbctl and most guides name them. Only matched in a Secure Boot folder,
	// since "db.key" alone could be anything.
	uefiKeys    = map[string]bool{"pk": true, "kek": true, "db": true, "dbx": true}
	keyFileExts = map[string]bool{".key": true, ".crt": true, ".pem": true, ".cer": true, ".der": true}

	signWords   = map[string]bool{"sign": true, "signing": true, "signer": true, "signature": true}
	signTargets = map[string]bool{
		"code": true, "firmware": true, "fw": true, "boot": true, "bootloader": true, "uefi": true,
		"image": true, "release": true, "apk": true, "package": true, "pkg": true, "kernel": true,
		"module": true, "driver": true, "update": true, "ota": true, "binary": true,
	}
	// Words that mean signing on their own (cosign is Sigstore's signing tool).
	signCompounds = map[string]bool{"codesign": true, "codesigning": true, "cosign": true, "secureboot": true, "authenticode": true, "fwsign": true}
)

func inUEFIFolder(dirs []string) bool {
	for _, d := range dirs {
		d = strings.ToLower(d)
		if d == "efi" || d == "sbctl" || strings.Contains(d, "uefi") || strings.Contains(d, "secureboot") ||
			strings.Contains(d, "secure-boot") || strings.Contains(d, "secure_boot") {
			return true
		}
	}
	return false
}

// testCode says where a test file is ("in a test folder", "in a test file"),
// or returns "" if the file isn't test code.
func testCode(name string) string {
	parts := strings.Split(name, "/")
	for _, p := range parts[:len(parts)-1] {
		if testDirs[strings.ToLower(p)] {
			return "in a test folder"
		}
	}
	if isTestFile(parts[len(parts)-1]) {
		return "in a test file"
	}
	return ""
}

// codeExts are the source files whose names can mark them as tests. Other
// files (a "test.pem", an "api-spec.yaml") aren't judged by name.
var codeExts = map[string]bool{
	".go": true, ".py": true, ".rb": true, ".rs": true, ".php": true,
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".ts": true, ".tsx": true, ".mts": true, ".cts": true,
	".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true,
	".cs": true, ".swift": true, ".dart": true, ".ex": true, ".exs": true,
	".c": true, ".cc": true, ".cpp": true,
}

// camelTestExts are the languages that name tests FooTest, FooTests or FooSpec.
// Elsewhere (OpenApiSpec.ts) those names usually aren't tests.
var camelTestExts = map[string]bool{
	".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true,
	".cs": true, ".swift": true, ".php": true,
}

// isTestFile reports whether a source file's name follows a test convention.
func isTestFile(base string) bool {
	ext := filepath.Ext(base)
	if !codeExts[strings.ToLower(ext)] {
		return false
	}
	stem := strings.TrimSuffix(base, ext)
	lower := strings.ToLower(stem)

	// env.spec.ts, app.test.js, app.e2e-spec.ts, login.cy.ts (Cypress),
	// scan_test.go, user_spec.rb, cache_test.exs
	for _, s := range []string{".test", ".spec", ".e2e-spec", ".cy", "_test", "_spec"} {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	// test_keys.py, conftest.py, Django's tests.py
	if strings.HasPrefix(lower, "test_") || lower == "conftest" || lower == "tests" {
		return true
	}
	if !camelTestExts[strings.ToLower(ext)] {
		return false
	}
	// KeyStoreTest.java, KeyStoreTests.cs, KeyStoreSpec.groovy: case matters,
	// so Contest.java and Latest.kt aren't tests.
	for _, s := range []string{"Test", "Tests", "Spec"} {
		if rest, ok := strings.CutSuffix(stem, s); ok && rest != "" {
			return true
		}
	}
	// KeyStoreIT.java (Maven integration tests), but not EDIT.java.
	if rest, ok := strings.CutSuffix(stem, "IT"); ok && rest != "" {
		c := rest[len(rest)-1]
		return c >= 'a' && c <= 'z'
	}
	return false
}
