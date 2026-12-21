package gostls_test

// End-to-end mock tests for Phase 3: client Certificate + CertificateVerify
// emission via Conn.Handshake(). These tests use the scripted-server
// infrastructure from handshake_test.go and exercise the full
// tls.Config.Certificates → ClientParams.Certificates plumbing.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	gost "github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/record"
	"github.com/tarantool/go-gostls/internal/suites"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// ============================================================================
// helpers
// ============================================================================.

// buildCertificateRequest builds a handshake CertificateRequest envelope.
// sigAlgs is a list of (hash, sig) pairs.
func buildCertificateRequest(certTypes []uint8, sigAlgs [][2]uint8) []byte {
	body := testutil.AppendU8Prefixed(nil, certTypes)

	sigBytes := make([]byte, 2*len(sigAlgs))
	for i, sa := range sigAlgs {
		sigBytes[2*i] = sa[0]
		sigBytes[2*i+1] = sa[1]
	}

	body = testutil.AppendU16Prefixed(body, sigBytes)
	body = testutil.AppendU16Prefixed(body, nil) // empty CA list.

	return wrapHS(13, body) // type 13 = CertificateRequest.
}

// newTestClientRSACert generates an RSA-2048 client certificate, returning the
// private key, DER bytes, and parsed certificate.
func newTestClientRSACert(t *testing.T) (*rsa.PrivateKey, []byte, *x509.Certificate) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	testutil.NoErr(t, err, "generate client RSA key")

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "client-auth"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	testutil.NoErr(t, err, "create client cert")

	cert, err := x509.ParseCertificate(der)
	testutil.NoErr(t, err, "parse client cert")

	return key, der, cert
}

// newTestClientECDSACert generates a self-signed ECDSA client certificate on
// curve, returning the private key and DER bytes.
func newTestClientECDSACert(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	testutil.NoErr(t, err, "generate client ECDSA key")

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "client-auth-ecdsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	testutil.NoErr(t, err, "create client ECDSA cert")

	return key, der
}

// loadGOSTClientCertificate loads a client certificate on a GOST key from
// testdata/gostclient: name.crt and the PKCS#8 key name.key, both written by
// OpenSSL with gost-engine.
func loadGOSTClientCertificate(t *testing.T, name string) gostls.Certificate {
	t.Helper()

	readPEM := func(file string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", "gostclient", file)) //nolint:gosec // A fixture path.
		testutil.NoErr(t, err, "read "+file)

		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatalf("%s: no PEM block", file)
		}

		return block.Bytes
	}

	key, err := x509gost.ParsePKCS8PrivateKey(readPEM(name + ".key"))
	testutil.NoErr(t, err, "ParsePKCS8PrivateKey "+name)

	return gostls.Certificate{Certificate: [][]byte{readPEM(name + ".crt")}, PrivateKey: key}
}

// signerOnly hides the concrete private key, as an external key store would.
func signerOnly(t *testing.T, cert gostls.Certificate) gostls.Certificate {
	t.Helper()

	signer, ok := cert.PrivateKey.(crypto.Signer)
	testutil.Ok(t, ok, "fixture key implements crypto.Signer")

	cert.PrivateKey = struct{ crypto.Signer }{signer}

	return cert
}

type recordingSigner struct {
	crypto.Signer

	publicCalls       int
	opts              crypto.SignerOpts
	digest, signature []byte
}

func (s *recordingSigner) Public() crypto.PublicKey {
	s.publicCalls++

	return s.Signer.Public()
}

func (s *recordingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.opts = opts
	s.digest = bytes.Clone(digest)

	sig, err := s.Signer.Sign(r, digest, opts)
	if err != nil {
		return nil, fmt.Errorf("test signer: %w", err)
	}

	s.signature = sig

	return sig, nil
}

// clientAuthServerResult holds the outcome of the scripted server side.
type clientAuthServerResult struct {
	certVerifySeen bool
	cvSig          []byte
	cvAlg          [2]uint8
	// transcriptBeforeCV is the SHA-256 of all handshake messages accumulated up
	// through (and including) ClientKeyExchange. This is what CertificateVerify
	// must sign over for sha256+rsa.
	transcriptBeforeCV []byte
	// transcriptBeforeCVRaw is the same transcript unhashed, for a
	// CertificateVerify signed with another hash.
	transcriptBeforeCVRaw []byte
	err                   error
}

// runServerWithCertReq drives the server side of an RSA-kx TLS 1.2 handshake
// that includes a CertificateRequest. Returns a result struct with what was
// observed from the client.
func runServerWithCertReq(
	t *testing.T,
	srvConn net.Conn,
	suite *suites.Suite,
	serverRandom [32]byte,
	sigAlgs [][2]uint8,
) clientAuthServerResult {
	t.Helper()

	var res clientAuthServerResult

	srvLayer := record.NewLayer(srvConn)

	// Helper to fail with context.
	fail := func(format string, args ...any) clientAuthServerResult {
		res.err = fmt.Errorf(format, args...)
		return res
	}

	tr := newHashAccumulator(suite.PRF.Hash)

	var raw bytes.Buffer

	// Read ClientHello.
	chCT, chPayload, err := srvLayer.ReadRecord()
	if err != nil || chCT != record.ContentTypeHandshake {
		return fail("read ClientHello: %v", err)
	}

	tr.Write(chPayload)
	raw.Write(chPayload)

	var clientRandom [32]byte

	copy(clientRandom[:], chPayload[6:38])

	// Send ServerHello.
	sh := buildServerHello(serverRandom, suite.ID)
	tr.Write(sh)
	raw.Write(sh)

	_ = srvLayer.WriteRecord(record.ContentTypeHandshake, sh)

	// Send Certificate.
	certMsg := buildCertificate([][]byte{testServerCertDER})
	tr.Write(certMsg)
	raw.Write(certMsg)

	_ = srvLayer.WriteRecord(record.ContentTypeHandshake, certMsg)

	// Send CertificateRequest.
	certReq := buildCertificateRequest([]uint8{0x01}, sigAlgs)
	tr.Write(certReq)
	raw.Write(certReq)

	_ = srvLayer.WriteRecord(record.ContentTypeHandshake, certReq)

	// Send ServerHelloDone (RSA KX — no SKE).
	shd := buildServerHelloDone()
	tr.Write(shd)
	raw.Write(shd)

	_ = srvLayer.WriteRecord(record.ContentTypeHandshake, shd)

	// Read client Certificate.
	_, clientCertPayload, err := srvLayer.ReadRecord()
	if err != nil {
		return fail("read client Certificate: %v", err)
	}

	tr.Write(clientCertPayload)
	raw.Write(clientCertPayload)

	// Read client CKE.
	_, ckePayload, err := srvLayer.ReadRecord()
	if err != nil {
		return fail("read client CKE: %v", err)
	}

	tr.Write(ckePayload)
	raw.Write(ckePayload)

	// Snapshot the transcript after CKE (before CertificateVerify).
	res.transcriptBeforeCV = tr.Sum()
	res.transcriptBeforeCVRaw = bytes.Clone(raw.Bytes())

	// Read the next record — it will be CertificateVerify or CCS.
	nextCT, nextPayload, err := srvLayer.ReadRecord()
	if err != nil {
		return fail("read after CKE: %v", err)
	}

	isCertVerify := nextCT == record.ContentTypeHandshake &&
		len(nextPayload) >= 4 &&
		nextPayload[0] == 15 // handshake type 15 = CertificateVerify.

	switch {
	case isCertVerify:
		res.certVerifySeen = true
		parseCertVerifyBody(&res, nextPayload)
		tr.Write(nextPayload)

		// Read CCS that follows CertificateVerify.
		for {
			ct, payload, err := srvLayer.ReadRecord()
			if err != nil {
				return fail("read CCS: %v", err)
			}

			if ct == record.ContentTypeChangeCipherSpec && len(payload) == 1 && payload[0] == 1 {
				break
			}
		}
	case nextCT == record.ContentTypeChangeCipherSpec:
		// No CertificateVerify.
		res.certVerifySeen = false
	default:
		return fail("unexpected record after CKE: ct=%d type=%d", nextCT, nextPayload[0])
	}

	// Decrypt pre-master from CKE body.
	// CKE body (inside envelope): uint16 ciphertext_len || ciphertext.
	ckeBody := ckePayload[4:] // skip 4-byte handshake envelope.
	if len(ckeBody) < 2 {
		return fail("CKE body too short")
	}

	ciphertext := ckeBody[2:]

	preMaster, err := rsa.DecryptPKCS1v15(rand.Reader, testServerKey, ciphertext)
	if err != nil {
		return fail("decrypt pre-master: %v", err)
	}

	masterSecret, err := suites.MasterSecret(suite, preMaster, clientRandom[:], serverRandom[:])
	if err != nil {
		return fail("master secret: %v", err)
	}

	km, err := expandKeysForTest(suite, masterSecret, clientRandom[:], serverRandom[:], 0)
	if err != nil {
		return fail("key expansion: %v", err)
	}

	recvProt, err := buildProtectorForTest(suite, km.ClientEncKey, km.ClientMACKey, km.ClientIV)
	if err != nil {
		return fail("recv protector: %v", err)
	}

	srvLayer.ChangeCipherSpec(nil, recvProt)

	// Read client Finished.
	_, finPayload, err := srvLayer.ReadRecord()
	if err != nil {
		return fail("read Finished: %v", err)
	}

	tr.Write(finPayload)

	// Send server CCS + Finished.
	_ = srvLayer.WriteRecord(record.ContentTypeChangeCipherSpec, []byte{1})

	sendProt, err := buildProtectorForTest(suite, km.ServerEncKey, km.ServerMACKey, km.ServerIV)
	if err != nil {
		return fail("send protector: %v", err)
	}

	srvLayer.ChangeCipherSpec(sendProt, nil)

	serverFinished := buildServerFinished(suite, masterSecret, tr.Sum())

	_ = srvLayer.WriteRecord(record.ContentTypeHandshake, serverFinished)

	return res
}

// parseCertVerifyBody extracts the signature algorithm and signature from a raw
// CertificateVerify handshake envelope (4-byte header + body).
func parseCertVerifyBody(res *clientAuthServerResult, envelope []byte) {
	if len(envelope) < 4 {
		return
	}

	bodyLen := uint32(envelope[1])<<16 | uint32(envelope[2])<<8 | uint32(envelope[3])
	cvBody := envelope[4 : 4+bodyLen]

	if len(cvBody) < 4 {
		return
	}

	sigLen := int(cvBody[2])<<8 | int(cvBody[3])
	if len(cvBody) < 4+sigLen {
		return
	}

	res.cvAlg = [2]uint8{cvBody[0], cvBody[1]}
	res.cvSig = append([]byte(nil), cvBody[4:4+sigLen]...)
}

// ============================================================================
// Tests
// ============================================================================.

// TestClient_Handshake_WithCertAuth_RSACert tests that when the server sends a
// CertificateRequest and the client has an RSA cert configured, the client
// emits Certificate + CKE + CertificateVerify and the handshake succeeds.
func TestClient_Handshake_WithCertAuth_RSACert(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	clientKey, clientDER, _ := newTestClientRSACert(t)

	suite, ok := suites.LookupByName("AES128-SHA256")
	testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	var serverRandom [32]byte

	serverRandom[0] = 0xCC

	resCh := make(chan clientAuthServerResult, 1)

	go func() {
		defer func() { _ = serverConn.Close() }()

		res := runServerWithCertReq(t, serverConn, suite, serverRandom, [][2]uint8{{0x04, 0x01}})
		resCh <- res
	}()

	config := &gostls.Config{
		ServerName: "test.example.com",
		RootCAs:    rootCAsForTest(t),
		Certificates: []gostls.Certificate{
			{Certificate: [][]byte{clientDER}, PrivateKey: clientKey},
		},
	}
	tlsConn := gostls.NewConn(clientConn, config)

	testutil.NoErr(t, tlsConn.Handshake(), "handshake")

	res := <-resCh
	testutil.NoErr(t, res.err, "server")

	if !res.certVerifySeen {
		t.Error("expected CertificateVerify, not observed")
	}

	t.Log("RSA client cert auth handshake succeeded")
}

// TestClient_Handshake_WithCertAuth_NoCert tests that when the server sends a
// CertificateRequest but the client has no cert, the client sends an empty
// Certificate and no CertificateVerify.
func TestClient_Handshake_WithCertAuth_NoCert(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	suite, ok := suites.LookupByName("AES128-SHA256")
	testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	var serverRandom [32]byte

	serverRandom[0] = 0xDD

	resCh := make(chan clientAuthServerResult, 1)

	go func() {
		defer func() { _ = serverConn.Close() }()

		res := runServerWithCertReq(t, serverConn, suite, serverRandom, [][2]uint8{{0x04, 0x01}})
		resCh <- res
	}()

	config := &gostls.Config{
		ServerName:   "test.example.com",
		RootCAs:      rootCAsForTest(t),
		Certificates: nil,
	}
	tlsConn := gostls.NewConn(clientConn, config)

	testutil.NoErr(t, tlsConn.Handshake(), "handshake")

	res := <-resCh
	testutil.NoErr(t, res.err, "server")

	if res.certVerifySeen {
		t.Error("expected no CertificateVerify when no client cert configured")
	}

	testutil.NotOk(t, tlsConn.ConnectionState().ClientCertificateSent, "empty client Certificate")
}

// TestClient_Handshake_NoCertReq_CertConfigured tests that when the server does NOT
// send a CertificateRequest, the client does not send a Certificate or CertificateVerify
// even if certs are configured (existing behavior preserved).
func TestClient_Handshake_NoCertReq_CertConfigured(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	clientKey, clientDER, _ := newTestClientRSACert(t)

	suite, ok := suites.LookupByName("AES128-SHA256")
	testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	var serverRandom [32]byte

	serverRandom[0] = 0xEE

	serverDone := make(chan error, 1)

	go func() {
		defer func() { _ = serverConn.Close() }()

		srv := newScriptedServer(t, serverConn)
		runner := newServerRunner(t, srv, suite)
		// runFullHandshake sends NO CertificateRequest — existing behavior.
		runner.runFullHandshake(serverRandom)

		serverDone <- nil
	}()

	config := &gostls.Config{
		ServerName: "test.example.com",
		RootCAs:    rootCAsForTest(t),
		Certificates: []gostls.Certificate{
			{Certificate: [][]byte{clientDER}, PrivateKey: clientKey},
		},
	}
	tlsConn := gostls.NewConn(clientConn, config)

	testutil.NoErr(t, tlsConn.Handshake(), "handshake")
	testutil.NoErr(t, <-serverDone, "server")

	t.Log("No-CertReq with cert configured: existing behavior preserved")
}

// TestClient_Handshake_WithCertAuth_VerifiesSignature verifies that the
// CertificateVerify signature is cryptographically correct: sha256+rsa over the
// transcript through ClientKeyExchange.
func TestClient_Handshake_WithCertAuth_VerifiesSignature(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	clientKey, clientDER, _ := newTestClientRSACert(t)

	suite, ok := suites.LookupByName("AES128-SHA256")
	testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	var serverRandom [32]byte

	serverRandom[0] = 0xAF

	resCh := make(chan clientAuthServerResult, 1)

	go func() {
		defer func() { _ = serverConn.Close() }()

		res := runServerWithCertReq(t, serverConn, suite, serverRandom, [][2]uint8{{0x04, 0x01}})
		resCh <- res
	}()

	config := &gostls.Config{
		ServerName: "test.example.com",
		RootCAs:    rootCAsForTest(t),
		Certificates: []gostls.Certificate{
			{Certificate: [][]byte{clientDER}, PrivateKey: clientKey},
		},
	}
	tlsConn := gostls.NewConn(clientConn, config)

	testutil.NoErr(t, tlsConn.Handshake(), "handshake")

	res := <-resCh
	testutil.NoErr(t, res.err, "server")

	if !res.certVerifySeen {
		t.Fatal("CertificateVerify was not observed")
	}

	// Verify: sha256+rsa over the transcript bytes up through CKE.
	// res.transcriptBeforeCV is SHA256(CH||SH||...||CKE), i.e. the hash already
	// computed. This is the digest that was signed by the client.
	if res.cvAlg[0] != 0x04 || res.cvAlg[1] != 0x01 {
		t.Errorf("expected sha256+rsa {0x04,0x01}, got {0x%02x,0x%02x}", res.cvAlg[0], res.cvAlg[1])
	}

	// res.transcriptBeforeCV IS the digest (SHA256 of raw transcript bytes).
	// RSA PKCS1v15 with SHA256 means: sign(SHA256(data)) where data = transcript.
	// The client called rsa.SignPKCS1v15(rand, key, crypto.SHA256, digest) where
	// digest = transcript.Sum(sha256.New) = SHA256(transcript_bytes).
	err := rsa.VerifyPKCS1v15(&clientKey.PublicKey, crypto.SHA256, res.transcriptBeforeCV, res.cvSig)
	if err != nil {
		t.Errorf("CertificateVerify signature invalid: %v", err)
	} else {
		t.Log("CertificateVerify signature verified successfully")
	}
}

// TestClient_Handshake_WithCertAuth_GOSTKey tests that a client certificate on
// a GOST key is sent with a CertificateVerify under the RFC 9189 algorithm of
// the key's size.
func TestClient_Handshake_WithCertAuth_GOSTKey(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	for _, tc := range []struct {
		name     string
		alg      [2]uint8
		external bool
	}{
		{"client256a", [2]uint8{0x08, 0x40}, false},
		{"client512a", [2]uint8{0x08, 0x41}, false},
		{"client256a", [2]uint8{0x08, 0x40}, true},
		{"client512a", [2]uint8{0x08, 0x41}, true},
	} {
		t.Run(fmt.Sprintf("%s/external=%t", tc.name, tc.external), func(t *testing.T) {
			t.Parallel()

			// Arrange.
			suite, ok := suites.LookupByName("AES128-SHA256")
			testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

			clientConn, serverConn := net.Pipe()

			defer func() { _ = clientConn.Close() }()

			resCh := make(chan clientAuthServerResult, 1)

			go func() {
				defer func() { _ = serverConn.Close() }()

				resCh <- runServerWithCertReq(t, serverConn, suite, [32]byte{0xA1},
					[][2]uint8{{0x04, 0x01}, {0x08, 0x40}, {0x08, 0x41}, {0xee, 0xee}, {0xef, 0xef}})
			}()

			cert := loadGOSTClientCertificate(t, tc.name)
			key, ok := cert.PrivateKey.(crypto.Signer)
			testutil.Ok(t, ok, "fixture signer")

			signer := &recordingSigner{Signer: key}
			if tc.external {
				cert.PrivateKey = signer
			}

			config := &gostls.Config{
				ServerName:   "test.example.com",
				RootCAs:      rootCAsForTest(t),
				Certificates: []gostls.Certificate{cert},
			}

			// Act.
			err := gostls.NewConn(clientConn, config).Handshake()

			// Assert.
			testutil.NoErr(t, err, "handshake")

			res := <-resCh
			testutil.NoErr(t, res.err, "server")
			testutil.Ok(t, res.certVerifySeen, "CertificateVerify sent")
			testutil.Equal(t, res.cvAlg, tc.alg, "CertificateVerify algorithm")

			h := gost.NewStreebog256Hash()
			if tc.alg[1] == 0x41 {
				h = gost.NewStreebog512Hash()
			}

			h.Write(res.transcriptBeforeCVRaw)

			digest := h.Sum(nil)

			slices.Reverse(res.cvSig)

			leaf, err := x509gost.ParseCertificate(cert.Certificate[0])
			testutil.NoErr(t, err, "client leaf")
			testutil.Ok(t, x509gost.VerifyDigest(leaf.GOSTPublicKey(), digest, res.cvSig), "CertificateVerify")

			if tc.external {
				testutil.Equal(t, signer.publicCalls, 1, "Public calls")
				testutil.Equal[crypto.SignerOpts](t, signer.opts, crypto.Hash(0), "Sign options")
				testutil.EqualBytes(t, signer.digest, digest, "Sign digest")
				testutil.EqualBytes(t, signer.signature, res.cvSig, "signer buffer unchanged")
			}
		})
	}
}

// TestClient_Handshake_WithCertAuth_ECDSAKey tests that an ECDSA client key
// signs the CertificateVerify with the algorithm of its curve, P-521 included:
// a P-521 key used to find no algorithm and send an empty Certificate (#26).
func TestClient_Handshake_WithCertAuth_ECDSAKey(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
		alg   [2]uint8
		hash  crypto.Hash
	}{
		{"P256", elliptic.P256(), [2]uint8{0x04, 0x03}, crypto.SHA256},
		{"P384", elliptic.P384(), [2]uint8{0x05, 0x03}, crypto.SHA384},
		{"P521", elliptic.P521(), [2]uint8{0x06, 0x03}, crypto.SHA512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			suite, ok := suites.LookupByName("AES128-SHA256")
			testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

			clientKey, clientDER := newTestClientECDSACert(t, tc.curve)
			clientConn, serverConn := net.Pipe()

			defer func() { _ = clientConn.Close() }()

			resCh := make(chan clientAuthServerResult, 1)

			go func() {
				defer func() { _ = serverConn.Close() }()

				resCh <- runServerWithCertReq(t, serverConn, suite, [32]byte{0xA3},
					[][2]uint8{{0x04, 0x01}, {0x04, 0x03}, {0x05, 0x03}, {0x06, 0x03}})
			}()

			config := &gostls.Config{
				ServerName: "test.example.com",
				RootCAs:    rootCAsForTest(t),
				Certificates: []gostls.Certificate{
					{Certificate: [][]byte{clientDER}, PrivateKey: clientKey},
				},
			}

			// Act.
			err := gostls.NewConn(clientConn, config).Handshake()

			// Assert.
			testutil.NoErr(t, err, "handshake")

			res := <-resCh
			testutil.NoErr(t, res.err, "server")
			testutil.Ok(t, res.certVerifySeen, "CertificateVerify sent")
			testutil.Equal(t, res.cvAlg, tc.alg, "CertificateVerify algorithm")

			h := tc.hash.New()
			h.Write(res.transcriptBeforeCVRaw)
			testutil.Ok(t, ecdsa.VerifyASN1(&clientKey.PublicKey, h.Sum(nil), res.cvSig),
				"CertificateVerify signature verifies")
		})
	}
}

// TestClient_Handshake_WithCertAuth_NoUsableSigAlg tests that a client key the
// server's CertificateRequest offers no algorithm for fails the handshake with
// an error that names the key and the offered algorithms, rather than
// completing it without client authentication (#26). The error has the same
// shape for every key type.
func TestClient_Handshake_WithCertAuth_NoUsableSigAlg(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	rsaKey, rsaDER, _ := newTestClientRSACert(t)
	p256Key, p256DER := newTestClientECDSACert(t, elliptic.P256())
	p521Key, p521DER := newTestClientECDSACert(t, elliptic.P521())

	for _, tc := range []struct {
		name    string
		cert    gostls.Certificate
		sigAlgs [][2]uint8
		want    string
	}{
		{
			"RSAKeyServerOffersECDSA",
			gostls.Certificate{Certificate: [][]byte{rsaDER}, PrivateKey: rsaKey},
			[][2]uint8{{0x04, 0x03}, {0x05, 0x03}},
			"(RSA key; server offers 0x0403, 0x0503)",
		},
		{
			"ECDSAKeyServerOffersRSA",
			gostls.Certificate{Certificate: [][]byte{p256DER}, PrivateKey: p256Key},
			[][2]uint8{{0x04, 0x01}},
			"(ECDSA P-256 key; server offers 0x0401)",
		},
		{
			// The reproducer from #26: a P-521 key against a server that
			// offers only the P-256 and P-384 algorithms.
			"P521KeyServerOffersOtherCurves",
			gostls.Certificate{Certificate: [][]byte{p521DER}, PrivateKey: p521Key},
			[][2]uint8{{0x04, 0x01}, {0x04, 0x03}, {0x05, 0x03}},
			"(ECDSA P-521 key; server offers 0x0401, 0x0403, 0x0503)",
		},
		{
			"GOSTKeyServerOffersNoGOST",
			loadGOSTClientCertificate(t, "client256a"),
			[][2]uint8{{0x04, 0x01}, {0x04, 0x03}},
			"(GOST R 34.10-2012 256-bit key; server offers 0x0401, 0x0403)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			suite, ok := suites.LookupByName("AES128-SHA256")
			testutil.Ok(t, ok, `LookupByName("AES128-SHA256")`)

			clientConn, serverConn := net.Pipe()

			defer func() { _ = clientConn.Close() }()

			resCh := make(chan clientAuthServerResult, 1)

			go func() {
				defer func() { _ = serverConn.Close() }()

				resCh <- runServerWithCertReq(t, serverConn, suite, [32]byte{0xA2}, tc.sigAlgs)
			}()

			config := &gostls.Config{
				ServerName:   "test.example.com",
				RootCAs:      rootCAsForTest(t),
				Certificates: []gostls.Certificate{tc.cert},
			}

			// Act.
			err := gostls.NewConn(clientConn, config).Handshake()

			// Assert.
			testutil.ErrContains(t, err,
				"the server's CertificateRequest offers no signature algorithm for the client key", "handshake")
			testutil.ErrContains(t, err, tc.want, "handshake")
			testutil.ErrNotIs(t, err, gostls.ErrClientCertNotRequested, "incompatible request")

			// The scripted server reads on after the alert; closing ends its
			// read.
			_ = clientConn.Close()

			res := <-resCh
			testutil.WantErr(t, res.err, "server: the client sent an alert instead of its Certificate")
		})
	}
}

// TestDial_RequestClientCert_ECDSAKey dials a crypto/tls server that requests
// a client certificate but does not require one, the setup in which #26 went
// unnoticed: a P-521 client certificate used to be dropped, and the handshake
// completed with the server seeing no certificate at all. The server must see
// the certificate, and crypto/tls must accept its CertificateVerify, for every
// curve.
func TestDial_RequestClientCert_ECDSAKey(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
	}{
		{"P256", elliptic.P256()},
		{"P384", elliptic.P384()},
		{"P521", elliptic.P521()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			clientKey, clientDER := newTestClientECDSACert(t, tc.curve)

			// G402 reads MaxVersion as "too low"; the client under test speaks
			// TLS 1.2 only, so the server has to stay there.
			cfg := &tls.Config{ //nolint:gosec
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{testServerCertDER},
					PrivateKey:  testServerKey,
				}},
				ClientAuth: tls.RequestClientCert,
				MinVersion: tls.VersionTLS12,
				MaxVersion: tls.VersionTLS12,
			}

			lc := &net.ListenConfig{}

			ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
			testutil.NoErr(t, err, "listen")

			defer func() { _ = ln.Close() }()

			type serverResult struct {
				peerCerts []*x509.Certificate
				err       error
			}

			srvCh := make(chan serverResult, 1)

			go func() {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					srvCh <- serverResult{err: acceptErr}

					return
				}

				tlsConn := tls.Server(conn, cfg)

				defer func() { _ = tlsConn.Close() }()

				hsErr := tlsConn.HandshakeContext(context.Background())
				srvCh <- serverResult{peerCerts: tlsConn.ConnectionState().PeerCertificates, err: hsErr}
			}()

			d := &gostls.Dialer{Config: &gostls.Config{
				ServerName: "test.example.com",
				RootCAs:    rootCAsForTest(t),
				Certificates: []gostls.Certificate{
					{Certificate: [][]byte{clientDER}, PrivateKey: clientKey},
				},
			}}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// Act.
			conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())

			// Assert.
			testutil.NoErr(t, err, "DialContext")

			_ = conn.Close()

			res := <-srvCh
			testutil.NoErr(t, res.err, "server handshake")
			testutil.Len(t, res.peerCerts, 1, "client certificates the server saw")
			testutil.EqualBytes(t, res.peerCerts[0].Raw, clientDER, "client certificate the server saw")
		})
	}
}

// TestClient_Config_ClientCerts_UnsupportedECDSACurve tests that an ECDSA key
// on a curve no signature algorithm exists for is a hard error at handshake
// start, before anything is sent, like an unsupported key type (#26).
func TestClient_Config_ClientCerts_UnsupportedECDSACurve(t *testing.T) {
	t.Parallel()

	// Arrange.
	key, der := newTestClientECDSACert(t, elliptic.P224())
	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()

	// Nothing should reach the server; if a ClientHello does, it is read and
	// the connection closed, so the test fails instead of blocking.
	go func() {
		_, _ = serverConn.Read(make([]byte, 1024))
		_ = serverConn.Close()
	}()

	config := &gostls.Config{
		Certificates:       []gostls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		InsecureSkipVerify: true,
	}

	// Act.
	err := gostls.NewConn(clientConn, config).Handshake()

	// Assert.
	testutil.ErrContains(t, err, "tls: Certificates[0].PrivateKey curve P-224", "handshake")
	testutil.ErrContains(t, err, "ECDSA PrivateKey has unsupported curve; want P-256, P-384 or P-521", "handshake")
}

// TestClient_Config_ClientCerts_GOSTKeyRejected tests that a GOST key the
// handshake cannot use, or one that does not belong to its leaf, is a hard
// error at handshake start, before anything is sent.
func TestClient_Config_ClientCerts_GOSTKeyRejected(t *testing.T) {
	t.Parallel()

	key256 := loadGOSTClientCertificate(t, "client256a")
	key512 := loadGOSTClientCertificate(t, "client512a")
	_, rsaLeaf, _ := newTestClientRSACert(t)

	key2001, err := x509gost.NewPrivateKey(x509gost.AlgoR341001, asn1.ObjectIdentifier{1, 2, 643, 2, 2, 35, 1},
		bytes.Repeat([]byte{0x01}, 32))
	testutil.NoErr(t, err, "NewPrivateKey(AlgoR341001)")

	for _, tc := range []struct {
		name string
		cert gostls.Certificate
		want string
	}{
		{
			"ExternalKeyOfAnotherCert",
			gostls.Certificate{
				Certificate: key256.Certificate,
				PrivateKey:  signerOnly(t, loadGOSTClientCertificate(t, "client256b")).PrivateKey,
			},
			"GOST private key does not match the leaf certificate's public key",
		},
		{
			"KeyOfAnotherCert",
			gostls.Certificate{Certificate: key256.Certificate, PrivateKey: key512.PrivateKey},
			"GOST private key does not match the leaf certificate's public key",
		},
		{
			"GOST2001Key",
			gostls.Certificate{Certificate: key256.Certificate, PrivateKey: key2001},
			"GOST R 34.10-2001 private keys are not supported",
		},
		{
			"NonGOSTLeaf",
			gostls.Certificate{Certificate: [][]byte{rsaLeaf}, PrivateKey: key256.PrivateKey},
			"leaf certificate does not carry a GOST public key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			clientConn, serverConn := net.Pipe()

			defer func() { _ = clientConn.Close() }()

			testutil.NoErr(t, serverConn.Close(), "close unused peer")

			config := &gostls.Config{Certificates: []gostls.Certificate{tc.cert}, InsecureSkipVerify: true}

			// Act.
			err := gostls.NewConn(clientConn, config).Handshake()

			// Assert.
			testutil.ErrContains(t, err, "Certificates[0]", "handshake")
			testutil.ErrContains(t, err, tc.want, "handshake")
		})
	}
}

func TestDial_OnlyValidatesFirstClientCertificate(t *testing.T) {
	t.Parallel()
	initTestFixtures(t)

	key, der := newTestClientECDSACert(t, elliptic.P256())
	valid := gostls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	invalid := gostls.Certificate{}
	seen := make(chan []*x509.Certificate, 1)
	ln := startTLSServerWithConfig(t, func(cfg *tls.Config) {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			seen <- state.PeerCertificates

			return nil
		}
	})

	defer func() { _ = ln.Close() }()

	cfg := &gostls.Config{
		ServerName:   "test.example.com",
		RootCAs:      rootCAsForTest(t),
		Certificates: []gostls.Certificate{valid, invalid},
	}
	conn, err := gostls.Dial("tcp", ln.Addr().String(), cfg)
	testutil.NoErr(t, err, "Dial with an unused invalid certificate")

	_ = conn.Close()

	peer := <-seen
	testutil.Len(t, peer, 1, "client chain")
	testutil.EqualBytes(t, peer[0].Raw, der, "first certificate")

	// The second entry must not become a fallback for an invalid first one.
	bad := cfg.Clone()

	bad.Certificates = []gostls.Certificate{invalid, valid}

	other, err := gostls.Dial("tcp", ln.Addr().String(), bad)
	if err == nil {
		_ = other.Close()

		t.Fatal("accepted an invalid first certificate")
	}

	testutil.ErrContains(t, err, "Certificates[0]", "invalid first certificate")
}

// TestClient_Config_ClientCerts_InvalidKeyType tests that clientCerts() returns
// a hard error for unsupported key types, surfaced at handshake start.
func TestClient_Config_ClientCerts_InvalidKeyType(t *testing.T) {
	t.Parallel()

	type wrapper struct{ crypto.Signer }

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoErr(t, err, "Ed25519 key")

	cert := loadGOSTClientCertificate(t, "client256a")

	for _, tc := range []struct {
		name string
		key  crypto.PrivateKey
	}{
		{"NotSigner", struct{}{}},
		{"Ed25519", edKey},
		{"EmptyEd25519", ed25519.PrivateKey(nil)},
		{"ShortEd25519", ed25519.PrivateKey{1}},
		{"ShortEd25519Pointer", &ed25519.PrivateKey{1}},
		{"WrappedRSA", wrapper{&rsa.PrivateKey{}}},
		{"NilWrapper", (*wrapper)(nil)},
		{"NilGOST", (*x509gost.PrivateKey)(nil)},
		{"NilRSA", (*rsa.PrivateKey)(nil)},
		{"NilECDSA", (*ecdsa.PrivateKey)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, peer := net.Pipe()

			defer func() { _ = client.Close() }()

			testutil.NoErr(t, peer.Close(), "close unused peer")

			cfg := &gostls.Config{Certificates: []gostls.Certificate{{
				Certificate: cert.Certificate, PrivateKey: tc.key,
			}}}
			err := gostls.NewConn(client, cfg).Handshake()
			testutil.ErrContains(t, err, "PrivateKey has unsupported type", "handshake")
		})
	}
}

// TestClient_Config_ClientCerts_EmptyChain tests that an empty Certificate
// chain (with no Leaf set) is a hard error.
func TestClient_Config_ClientCerts_EmptyChain(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	testutil.NoErr(t, err, "generate RSA key")

	config := &gostls.Config{
		Certificates: []gostls.Certificate{
			{
				Certificate: nil, // empty — hard error.
				PrivateKey:  key,
			},
		},
		InsecureSkipVerify: true,
	}

	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	go func() {
		buf := make([]byte, 1024)

		_, _ = serverConn.Read(buf)

		_ = serverConn.Close()
	}()

	tlsConn := gostls.NewConn(clientConn, config)

	err = tlsConn.Handshake()
	testutil.WantErr(t, err, "handshake with an empty Certificate chain")

	t.Logf("correctly rejected empty Certificate chain: %v", err)
}

// TestClient_Config_ClientCerts_EmptyChain_WithLeaf covers the path where the
// caller pre-parses Leaf but leaves the Certificate chain nil. The chain is
// what goes on the wire; a zero-length entry would be a malformed Certificate
// message per RFC 5246 §7.4.2, so clientCerts() must still reject —
// validation cannot be skipped when Leaf is non-nil.
func TestClient_Config_ClientCerts_EmptyChain_WithLeaf(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	testutil.NoErr(t, err, "generate RSA key")

	// Generate a real cert just so we have a valid *x509.Certificate to
	// populate Leaf; the bug path is the Certificate chain being nil while
	// Leaf is non-nil.
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	testutil.NoErr(t, err, "create cert")

	parsed, err := x509.ParseCertificate(der)
	testutil.NoErr(t, err, "parse cert")

	config := &gostls.Config{
		Certificates: []gostls.Certificate{
			{
				Leaf:        parsed, // pre-parsed, non-nil.
				Certificate: nil,    // but DER bytes missing — hard error.
				PrivateKey:  key,
			},
		},
		InsecureSkipVerify: true,
	}

	clientConn, serverConn := net.Pipe()

	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	go func() {
		buf := make([]byte, 1024)

		_, _ = serverConn.Read(buf)

		_ = serverConn.Close()
	}()

	tlsConn := gostls.NewConn(clientConn, config)

	err = tlsConn.Handshake()
	testutil.WantErr(t, err, "handshake with an empty Certificate chain and a parsed Leaf")

	t.Logf("correctly rejected empty Certificate chain + parsed Leaf: %v", err)
}
