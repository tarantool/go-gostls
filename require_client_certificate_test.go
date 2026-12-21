package gostls_test

import (
	"bytes"
	"crypto/elliptic"
	"crypto/tls"
	"net"
	"testing"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/record"
	"github.com/tarantool/go-gostls/internal/testutil"
)

func TestConfig_RequireClientCertificate_NoCertificate(t *testing.T) {
	t.Parallel()

	client, peer := net.Pipe()

	defer func() { _ = client.Close() }()

	testutil.NoErr(t, peer.Close(), "close unused peer")

	raw := &writeRecorder{Conn: client}
	conn := gostls.NewConn(raw, &gostls.Config{
		ServerName:               "test.example.com",
		RequireClientCertificate: true,
	})

	err := conn.Handshake()
	testutil.ErrContains(t, err, "RequireClientCertificate requires a client certificate", "handshake")
	testutil.ErrNotIs(t, err, gostls.ErrClientCertNotRequested, "missing credentials")
	testutil.Len(t, raw.snapshot(), 0, "writes before configuration validation")
}

func TestConfig_RequireClientCertificate_NoRequest(t *testing.T) {
	t.Parallel()

	ln := startStdlibTLSServer(t)

	defer func() { _ = ln.Close() }()

	client, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	testutil.NoErr(t, err, "dial")

	defer func() { _ = client.Close() }()

	raw := &writeRecorder{Conn: withDeadline(client)}
	key, der := newTestClientECDSACert(t, elliptic.P256())
	conn := gostls.NewConn(raw, &gostls.Config{
		ServerName:               "test.example.com",
		RootCAs:                  rootCAsForTest(t),
		Certificates:             []gostls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		RequireClientCertificate: true,
	})

	err = conn.Handshake()
	testutil.ErrIs(t, err, gostls.ErrClientCertNotRequested, "handshake")
	testutil.ErrContains(t, err, "server did not request a client certificate", "handshake")

	state := conn.ConnectionState()
	testutil.NotOk(t, state.HandshakeComplete, "failed handshake")
	testutil.NotOk(t, state.ClientCertificateSent, "no request")

	// Only ClientHello and a fatal alert may leave the client.
	wire := bytes.Join(raw.snapshot(), nil)
	testutil.EqualBytes(t, recordTypes(t, wire),
		[]byte{record.ContentTypeHandshake, record.ContentTypeAlert}, "records")

	alert := record.EncodeAlert(record.AlertLevelFatal, record.AlertHandshakeFailure)
	testutil.EqualBytes(t, wire[len(wire)-len(alert):], alert, "alert")
}

func TestDial_RequireClientCertificate(t *testing.T) {
	t.Parallel()

	ln := startTLSServerWithConfig(t, func(cfg *tls.Config) {
		cfg.ClientAuth = tls.RequestClientCert
	})

	defer func() { _ = ln.Close() }()

	key, der := newTestClientECDSACert(t, elliptic.P256())
	cfg := &gostls.Config{
		ServerName:               "test.example.com",
		RootCAs:                  rootCAsForTest(t),
		Certificates:             []gostls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		RequireClientCertificate: true,
	}

	conn, err := gostls.Dial("tcp", ln.Addr().String(), cfg)
	testutil.NoErr(t, err, "Dial")

	defer func() { _ = conn.Close() }()

	testutil.Ok(t, conn.ConnectionState().ClientCertificateSent, "client certificate sent")
}
