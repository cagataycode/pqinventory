package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cagataycode/pqinventory/internal/finding"
)

func TestParseTarget(t *testing.T) {
	tests := map[string]Target{
		"example.com":                  {"tls", "example.com", "443"},
		"example.com:8443":             {"tls", "example.com", "8443"},
		"https://example.com/login?x":  {"tls", "example.com", "443"},
		"https://example.com:8443/":    {"tls", "example.com", "8443"},
		"tls://ldap.example.com:636":   {"tls", "ldap.example.com", "636"},
		"example.com:22":               {"ssh", "example.com", "22"},
		"git@github.com":               {"ssh", "github.com", "22"},
		"ssh://git@example.com:2222":   {"ssh", "example.com", "2222"},
		"ssh://example.com":            {"ssh", "example.com", "22"},
		"10.0.0.5":                     {"tls", "10.0.0.5", "443"},
		"[2001:db8::1]:8443":           {"tls", "2001:db8::1", "8443"},
		"[2001:db8::1]":                {"tls", "2001:db8::1", "443"},
		"https://[2001:db8::1]:9443/x": {"tls", "2001:db8::1", "9443"},
	}
	for in, want := range tests {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{"ftp://example.com", "", "https://", "example.com:0", "example.com:http", "example.com:70000"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q): want an error", bad)
		}
	}
}

func target(t *testing.T, proto, addr string) Target {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return Target{Proto: proto, Host: host, Port: port}
}

// tlsServer starts a TLS server with an ECDSA P-256 certificate that
// completes handshakes and hangs up.
func tlsServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Issuing CA"}}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "server.test"},
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}
	return listenTLS(t, cfg)
}

// tlsServerWith serves cert, with whatever chain it carries.
func tlsServerWith(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	return listenTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}})
}

func listenTLS(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

func byKind(t *testing.T, fs []finding.Finding, kind string) finding.Finding {
	t.Helper()
	for _, f := range fs {
		if f.Kind == kind {
			return f
		}
	}
	t.Fatalf("no %s finding in %+v", kind, fs)
	return finding.Finding{}
}

func TestProbeTLS(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *tls.Config
		risk    finding.Risk
		alg     string
		detail  string
		reason  string
		fixPart string
	}{
		{"post-quantum (Go's defaults)", &tls.Config{}, finding.OK, "X25519MLKEM768", "TLS 1.3", "Post-quantum hybrid", ""},
		{"classical only", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
			finding.High, "X25519", "TLS 1.3", "Classical key exchange only", "Enable the hybrid X25519MLKEM768"},
		{"TLS 1.2", &tls.Config{MaxVersion: tls.VersionTLS12},
			finding.High, "X25519", "TLS 1.2", "TLS 1.2 can't use post-quantum", "Enable TLS 1.3"},
		{"TLS 1.0", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10},
			finding.Critical, "X25519", "TLS 1.0", "deprecated (RFC 8996)", "Turn off TLS 1.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := tlsServer(t, tt.cfg)
			fs, err := probeTLS(context.Background(), target(t, "tls", addr), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			kx := byKind(t, fs, "tls-key-exchange")
			if kx.Risk != tt.risk || kx.Algorithm != tt.alg || kx.Context != finding.ContextTLS || kx.File != addr {
				t.Errorf("key exchange: got %s/%s/%q/%s, want %s/%s/tls-server/%s", kx.Risk, kx.Algorithm, kx.Context, kx.File, tt.risk, tt.alg, addr)
			}
			if !strings.HasPrefix(kx.Detail, tt.detail) || !strings.Contains(kx.Reason, tt.reason) || !strings.Contains(kx.Fix, tt.fixPart) {
				t.Errorf("key exchange: detail %q, reason %q, fix %q", kx.Detail, kx.Reason, kx.Fix)
			}

			cert := byKind(t, fs, "certificate")
			if cert.Algorithm != "ECDSA" || cert.Risk != finding.High || cert.Context != finding.ContextTLS ||
				!strings.Contains(cert.Detail, "subject server.test") || !strings.Contains(cert.Detail, "issued by Test Issuing CA") {
				t.Errorf("certificate: got %s/%s/%q, detail %q", cert.Algorithm, cert.Risk, cert.Context, cert.Detail)
			}
		})
	}
}

// kexInit builds the SSH packet a server sends after its version line.
func kexInit(kex, hostKeys string) []byte {
	p := append([]byte{sshKexInit}, make([]byte, 16)...)
	for _, l := range []string{kex, hostKeys, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	p = append(p, 0, 0, 0, 0, 0) // first_kex_packet_follows, reserved
	pad := 8 - (len(p)+5)%8
	if pad < 4 {
		pad += 8
	}
	pkt := binary.BigEndian.AppendUint32(nil, uint32(1+len(p)+pad))
	pkt = append(pkt, byte(pad))
	pkt = append(pkt, p...)
	return append(pkt, make([]byte, pad)...)
}

// sshServer sends greeting (which should end with a version line) and then
// packet, and waits for the client to hang up.
func sshServer(t *testing.T, greeting string, packet []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.WriteString(c, greeting)
				_, _ = bufio.NewReader(c).ReadString('\n') // the client's version line
				_, _ = c.Write(packet)
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestProbeSSH(t *testing.T) {
	type want struct {
		kind string
		alg  string
		risk finding.Risk
	}
	tests := []struct {
		name     string
		greeting string
		kex      string
		hostKeys string
		want     []want
	}{
		{
			"OpenSSH 10", "SSH-2.0-OpenSSH_10.3\r\n",
			"mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
			"rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519",
			[]want{
				{"ssh-key-exchange", "mlkem768x25519", finding.OK},
				{"ssh-host-key", "RSA", finding.Medium},
				{"ssh-host-key", "ECDSA", finding.High},
				{"ssh-host-key", "Ed25519", finding.High},
			},
		},
		{
			"OpenSSH 9.0 with a banner first", "Authorized use only\r\nSSH-2.0-OpenSSH_9.0\r\n",
			"sntrup761x25519-sha512@openssh.com,curve25519-sha256",
			"ssh-ed25519",
			[]want{
				{"ssh-key-exchange", "sntrup761x25519", finding.OK},
				{"ssh-host-key", "Ed25519", finding.High},
			},
		},
		{
			"legacy", "SSH-1.99-OldSSH_1.0\r\n",
			"curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group1-sha1",
			"ssh-rsa,ssh-dss",
			[]want{
				{"ssh-key-exchange", "curve25519", finding.High},
				{"ssh-key-exchange", "DH-1024", finding.Critical},
				{"ssh-host-key", "RSA", finding.Medium},
				{"ssh-host-key", "DSA", finding.Critical},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := sshServer(t, tt.greeting, kexInit(tt.kex, tt.hostKeys))
			fs, err := probeSSH(context.Background(), target(t, "ssh", addr), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if len(fs) != len(tt.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(fs), len(tt.want), fs)
			}
			for i, w := range tt.want {
				f := fs[i]
				if f.Kind != w.kind || f.Algorithm != w.alg || f.Risk != w.risk || f.Context != finding.ContextSSH || f.File != addr {
					t.Errorf("finding %d: got %s/%s/%s/%q, want %s/%s/%s/ssh-server", i, f.Kind, f.Algorithm, f.Risk, f.Context, w.kind, w.alg, w.risk)
				}
			}
			if kx := fs[0]; strings.Contains(kx.Detail, "ext-info") || strings.Contains(kx.Detail, "kex-strict") {
				t.Errorf("detail lists pseudo-methods: %q", kx.Detail)
			}
		})
	}

	ecdsa := mustSSH(t, "ecdsa-sha2-nistp384")
	if ecdsa[1].Curve != "P-384" || ecdsa[1].KeyBits != 384 {
		t.Errorf("ECDSA host key: got curve %q, %d bits", ecdsa[1].Curve, ecdsa[1].KeyBits)
	}
	if ecdsa[1].Risk != finding.Medium || ecdsa[1].Fix != fixSSHHostKey {
		t.Errorf("P-384 host key: got %s, fix %q", ecdsa[1].Risk, ecdsa[1].Fix)
	}
	if f := mustSSH(t, "ssh-ed25519")[1]; !strings.HasPrefix(f.Fix, fixSSHHostKey) || !strings.Contains(f.Fix, "ECDSA P-384") {
		t.Errorf("Ed25519 host key: fix %q, want the SSH advice and the P-384 step", f.Fix)
	}
}

func mustSSH(t *testing.T, hostKeys string) []finding.Finding {
	t.Helper()
	addr := sshServer(t, "SSH-2.0-Test\r\n", kexInit("curve25519-sha256", hostKeys))
	fs, err := probeSSH(context.Background(), target(t, "ssh", addr), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestProbeSSHErrors(t *testing.T) {
	tests := map[string]struct {
		greeting string
		packet   []byte
		err      string
	}{
		"SSH 1 only":       {"SSH-1.5-Old\r\n", nil, "obsolete SSH protocol 1"},
		"not SSH":          {"220 smtp.example.test ESMTP\r\n", nil, "no SSH version line"},
		"bad first packet": {"SSH-2.0-Test\r\n", []byte{0, 0, 0, 12, 4, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "isn't a key exchange offer"},
	}
	for name, tt := range tests {
		addr := sshServer(t, tt.greeting, tt.packet)
		_, err := probeSSH(context.Background(), target(t, "ssh", addr), 2*time.Second)
		if err == nil || !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: got error %v, want one containing %q", name, err, tt.err)
		}
	}
}

func TestRun(t *testing.T) {
	tlsAddr := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	sshAddr := sshServer(t, "SSH-2.0-Test\r\n", kexInit("mlkem768x25519-sha256", "ecdsa-sha2-nistp384"))
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()

	res := Run([]Target{target(t, "ssh", sshAddr), target(t, "tls", closedAddr), target(t, "tls", tlsAddr)}, Options{Timeout: 5 * time.Second})
	if res.ServersProbed != 2 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], closedAddr+" (TLS)") {
		t.Fatalf("got %d probed, errors %q", res.ServersProbed, res.Errors)
	}
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i].Risk > res.Findings[i-1].Risk {
			t.Fatalf("findings not sorted by risk: %+v", res.Findings)
		}
	}
	if f := res.Findings[0]; f.Risk != finding.High || f.File != tlsAddr {
		t.Errorf("first finding: got %s on %s, want high on %s", f.Risk, f.File, tlsAddr)
	}
}

func TestRunCancel(t *testing.T) {
	// A server that accepts and then says nothing, so only cancelling ends the probe.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	addr := ln.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	res := Run([]Target{target(t, "ssh", addr), target(t, "tls", addr)}, Options{Timeout: 30 * time.Second, Context: ctx})
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("cancelling took %s", took)
	}
	if res.ServersProbed != 0 || len(res.Errors) != 2 {
		t.Errorf("got %d probed, errors %q; want 0 and 2 errors", res.ServersProbed, res.Errors)
	}
}
