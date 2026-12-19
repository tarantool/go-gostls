package gostls_test

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// TestConnectionState_AfterHandshake dials a real stdlib TLS 1.2 server and
// checks that the state reports what was actually negotiated. Asking which
// suite was negotiated is the reason the type exists, so an ID that is merely
// non-zero is not enough — it has to be one this module offered.
func TestConnectionState_AfterHandshake(t *testing.T) {
	t.Parallel()

	ln := startStdlibTLSServer(t)

	defer func() { _ = ln.Close() }()

	conn, err := gostls.Dial("tcp", ln.Addr().String(), &gostls.Config{
		RootCAs:    rootCAsForTest(t),
		ServerName: "test.example.com",
	})
	testutil.NoErr(t, err, "Dial")

	defer func() { _ = conn.Close() }()

	state := conn.ConnectionState()

	if !state.HandshakeComplete {
		t.Error("HandshakeComplete = false after a successful Dial")
	}

	if state.Version != gostls.VersionTLS12 {
		t.Errorf("Version = 0x%04x, want 0x%04x", state.Version, gostls.VersionTLS12)
	}

	if state.ServerName != "test.example.com" {
		t.Errorf("ServerName = %q, want %q", state.ServerName, "test.example.com")
	}

	registered := false

	for _, s := range gostls.AllSuites() {
		if s.ID == state.CipherSuite {
			registered = true

			t.Logf("negotiated %s (0x%04x)", s.Name, s.ID)

			break
		}
	}

	if !registered {
		t.Errorf("CipherSuite = 0x%04x, which is not a registered suite", state.CipherSuite)
	}

	if len(state.PeerCertificates) == 0 {
		t.Fatal("PeerCertificates is empty")
	}

	if state.PeerCertificates[0].Subject.CommonName != "test.example.com" {
		t.Errorf(
			"leaf CommonName = %q, want %q",
			state.PeerCertificates[0].Subject.CommonName, "test.example.com",
		)
	}

	// The same chain has to be reachable in the GOST view, since that is the
	// only one that can carry a GOST key — even when, as here, the peer used
	// an RSA certificate.
	if len(state.GOSTPeerCertificates) != len(state.PeerCertificates) {
		t.Errorf(
			"GOSTPeerCertificates has %d entries, PeerCertificates has %d; want the same chain",
			len(state.GOSTPeerCertificates), len(state.PeerCertificates),
		)
	}
}

// TestConnectionState_BeforeHandshake checks that the state is readable on a
// connection whose handshake has not run, and that it does not claim a
// completed handshake or trigger one. crypto/tls behaves the same way.
func TestConnectionState_BeforeHandshake(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()

	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()

	conn := gostls.NewConn(client, &gostls.Config{InsecureSkipVerify: true})

	state := conn.ConnectionState()

	if state.HandshakeComplete {
		t.Error("HandshakeComplete = true before any handshake")
	}

	if state.Version != 0 || state.CipherSuite != 0 {
		t.Errorf(
			"Version = 0x%04x, CipherSuite = 0x%04x before any handshake, want both zero",
			state.Version, state.CipherSuite,
		)
	}

	if state.PeerCertificates != nil {
		t.Errorf("PeerCertificates = %v before any handshake, want nil", state.PeerCertificates)
	}
}

// TestConnectionState_AfterFailedHandshake checks that a handshake that failed
// leaves the state empty rather than half-filled. A caller that logs the state
// on error must not read a suite that was never agreed on.
func TestConnectionState_AfterFailedHandshake(t *testing.T) {
	t.Parallel()

	ln := startStdlibTLSServer(t)

	defer func() { _ = ln.Close() }()

	// NewConn rather than Dial: a failed Dial hands back no *Conn, and the
	// state after the failure is exactly what this test is about.
	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	testutil.NoErr(t, err, "net.Dialer.DialContext")

	defer func() { _ = raw.Close() }()

	// Wrong ServerName against a certificate for test.example.com: the
	// handshake gets far enough to pick a suite, then fails verification.
	conn := gostls.NewConn(raw, &gostls.Config{
		RootCAs:    rootCAsForTest(t),
		ServerName: "wrong.example.com",
	})

	testutil.WantErr(t, conn.Handshake(), "Handshake with a mismatched ServerName")

	state := conn.ConnectionState()

	if state.HandshakeComplete {
		t.Error("HandshakeComplete = true after a failed handshake")
	}

	if state.CipherSuite != 0 {
		t.Errorf("CipherSuite = 0x%04x after a failed handshake, want 0", state.CipherSuite)
	}

	if state.PeerCertificates != nil {
		t.Errorf("PeerCertificates = %v after a failed handshake, want nil", state.PeerCertificates)
	}
}

func TestConnectionState_ClientCertificateSent(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	clientKey, clientDER := newTestClientECDSACert(t, elliptic.P256())
	config := &gostls.Config{
		RootCAs:      rootCAsForTest(t),
		ServerName:   "test.example.com",
		Certificates: []gostls.Certificate{{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}},
	}

	for _, tc := range []struct {
		name       string
		clientAuth tls.ClientAuthType
		want       bool
	}{
		{"required", tls.RequireAnyClientCert, true},
		{"not requested", tls.NoClientCert, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ln := startTLSServerWithConfig(t, func(cfg *tls.Config) {
				cfg.ClientAuth = tc.clientAuth
			})

			defer func() { _ = ln.Close() }()

			conn, err := gostls.Dial("tcp", ln.Addr().String(), config)
			testutil.NoErr(t, err, "Dial")

			defer func() { _ = conn.Close() }()

			testutil.Equal(t, conn.ConnectionState().ClientCertificateSent, tc.want, "ClientCertificateSent")
		})
	}
}

func TestConnectionState_RejectedClientCertificate(t *testing.T) {
	t.Parallel()

	key, der := newTestClientECDSACert(t, elliptic.P256())
	received := make(chan int, 1)
	errRejected := errors.New("reject client certificate")
	ln := startTLSServerWithConfig(t, func(cfg *tls.Config) {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			received <- len(state.PeerCertificates)
			return errRejected
		}
	})

	defer func() { _ = ln.Close() }()

	raw, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	testutil.NoErr(t, err, "dial")

	defer func() { _ = raw.Close() }()

	conn := gostls.NewConn(withDeadline(raw), &gostls.Config{
		RootCAs:      rootCAsForTest(t),
		ServerName:   "test.example.com",
		Certificates: []gostls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})

	err = conn.Handshake()
	testutil.ErrContains(t, err, "remote error", "server rejected certificate")

	select {
	case n := <-received:
		testutil.Equal(t, n, 1, "certificates received by server")
	default:
		t.Fatal("server never received the client certificate")
	}

	state := conn.ConnectionState()
	testutil.NotOk(t, state.HandshakeComplete, "failed handshake")
	testutil.NotOk(t, state.ClientCertificateSent, "failed handshake must not publish state")
}

func TestConnectionState_SNI(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, want string }{
		{"", ""}, // Dial derives 127.0.0.1 from the listener address.
		{"192.0.2.1", ""},
		{"::1", ""},
		{"[fe80::1%eth0]", ""},
		{"test.example.com", "test.example.com"},
		{"test.example.com.", "test.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			seen := make(chan string, 1)
			ln := startTLSServerWithConfig(t, func(cfg *tls.Config) {
				cfg.VerifyConnection = func(state tls.ConnectionState) error {
					seen <- state.ServerName

					return nil
				}
			})

			defer func() { _ = ln.Close() }()

			conn, err := gostls.Dial("tcp", ln.Addr().String(), &gostls.Config{
				ServerName: tc.name, InsecureSkipVerify: true,
			})
			testutil.NoErr(t, err, "Dial")

			defer func() { _ = conn.Close() }()

			testutil.Equal(t, <-seen, tc.want, "ClientHello SNI")
			testutil.Equal(t, conn.ConnectionState().ServerName, tc.want, "ConnectionState.ServerName")
		})
	}
}

func TestDial_MatchingIPWithoutSNI(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	leaf := *testServerCert

	leaf.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}

	der, err := x509.CreateCertificate(rand.Reader, &leaf, testCACert, &testServerKey.PublicKey, testCAKey)
	testutil.NoErr(t, err, "create server certificate with an IP SAN")

	ln := startTLSServerWithConfig(t, func(cfg *tls.Config) {
		cfg.Certificates[0].Certificate = [][]byte{der}
	})

	defer func() { _ = ln.Close() }()

	conn, err := gostls.Dial("tcp", ln.Addr().String(), &gostls.Config{RootCAs: rootCAsForTest(t)})
	testutil.NoErr(t, err, "Dial with matching IP SAN")

	defer func() { _ = conn.Close() }()

	testutil.Equal(t, conn.ConnectionState().ServerName, "", "SNI for a verified IP address")
}

func TestDial_VerifiesIPWithoutSNI(t *testing.T) {
	t.Parallel()

	ln := startStdlibTLSServer(t)

	defer func() { _ = ln.Close() }()

	// The trusted certificate has a DNS SAN but no IP SAN.
	conn, err := gostls.Dial("tcp", ln.Addr().String(), &gostls.Config{RootCAs: rootCAsForTest(t)})
	if err == nil {
		_ = conn.Close()

		t.Fatal("accepted a DNS-only certificate for an IP address")
	}

	var mismatch x509.HostnameError
	if !errors.As(err, &mismatch) || mismatch.Host != "127.0.0.1" {
		t.Fatalf("expected IP address verification failure, got %v", err)
	}
}
