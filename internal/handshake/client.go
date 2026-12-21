package handshake

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/tarantool/go-gostls/internal/ke"
	"github.com/tarantool/go-gostls/internal/record"
	"github.com/tarantool/go-gostls/internal/suites"
)

// ClientCertificate holds a client certificate chain and its private key for
// mutual TLS authentication. It mirrors tls.Certificate in structure but is
// internal to the handshake package.
type ClientCertificate struct {
	// RawChain holds the DER-encoded certificate chain, leaf first. It is
	// emitted verbatim in the client Certificate message, so it must hold at
	// least one entry and no entry may be empty. The caller validates this.
	RawChain [][]byte
	// PrivateKey is the private key corresponding to the leaf certificate's
	// public key. Must be *rsa.PrivateKey, *ecdsa.PrivateKey or a GOST
	// R 34.10-2012 crypto.Signer.
	PrivateKey crypto.PrivateKey
}

// sigHashSHA256RSA is sha256+rsa_pkcs1.
const (
	sigHashByte    = uint8(0x04) // sha256 hash.
	sigHashSHA384  = uint8(0x05) // sha384 hash.
	sigHashSHA1    = uint8(0x02) // sha1 hash (legacy).
	sigHashSHA512  = uint8(0x06) // sha512 hash.
	sigAlgRSA      = uint8(0x01) // rsa_pkcs1.
	sigAlgECDSA    = uint8(0x03) // ecdsa.
	curveTypeNamed = uint8(0x03) // RFC 4492: named_curve.
	hostNameType   = uint8(0x00) // RFC 6066: host_name.
	tlsVersion12   = uint16(0x0303)
)

// clientSigAlgsAdvertised is the single source of truth for the
// SignatureAlgorithms extension sent in ClientHello, and so for the algorithms
// a ServerKeyExchange signature may use. sendClientHello references this slice.
var clientSigAlgsAdvertised = []SigAndHash{
	{Hash: sigHashByte, Sig: sigAlgRSA},     // rsa_pkcs1_sha256.
	{Hash: sigHashSHA384, Sig: sigAlgRSA},   // rsa_pkcs1_sha384.
	{Hash: sigHashByte, Sig: sigAlgECDSA},   // ecdsa_secp256r1_sha256.
	{Hash: sigHashSHA384, Sig: sigAlgECDSA}, // ecdsa_secp384r1_sha384.
	{Hash: sigHashSHA512, Sig: sigAlgECDSA}, // ecdsa_secp521r1_sha512.
	// SHA-1 is intentionally not offered: a SHA-1 server-authentication
	// signature is vulnerable to collision attacks, and verifyServerKeyExchange
	// rejects any algorithm not in this list (RFC 5246 §7.4.1.4.1).
}

// sigAlgAdvertised reports whether the (hash, sig) algorithm pair appears in
// clientSigAlgsAdvertised, i.e. whether the client offered it in the ClientHello
// signature_algorithms extension. Per RFC 5246 §7.4.1.4.1 / §7.4.3 the server's
// ServerKeyExchange signature MUST use one of the algorithms the client offered.
func sigAlgAdvertised(hashAlg, sigAlg uint8) bool {
	for _, a := range clientSigAlgsAdvertised {
		if a.Hash == hashAlg && a.Sig == sigAlg {
			return true
		}
	}

	return false
}

// clientAuthSigAlgs lists, in order of preference, the algorithms the client
// can sign CertificateVerify with. selectClientSigAlg iterates it to find the
// first entry the server also supports and the client key can produce.
//
// It extends clientSigAlgsAdvertised with the GOST algorithms, which serve
// client authentication only. They stay out of the ClientHello: the server
// checks the CertificateVerify algorithm against the list it sent in its own
// CertificateRequest, not against the ClientHello (OpenSSL 3.0 does so in
// tls12_check_peer_sigalg), and offering them there would also widen what
// verifyServerKeyExchange accepts.
var clientAuthSigAlgs = slices.Concat(clientSigAlgsAdvertised, gostClientAuthAlgs)

// availableCipherNames is the set of cipher names negotiable by the default
// client configuration. GOST suites are registered in every build (clean-room
// backend) but are not included in this default set; applications requesting
// GOST must set Config.CipherSuites explicitly.
var availableCipherNames = map[string]bool{
	"AES-128-CBC":       true,
	"AES-256-CBC":       true,
	"AES-128-GCM":       true,
	"AES-256-GCM":       true,
	"CHACHA20-POLY1305": true,
}

// AvailableSuites returns the list of cipher suite IDs that can be negotiated
// in this phase, filtered to the cipher families listed in availableCipherNames.
func AvailableSuites() []uint16 {
	all := suites.All()
	ids := make([]uint16, 0, len(all))

	for _, s := range all {
		if availableCipherNames[s.Cipher.Name] {
			ids = append(ids, s.ID)
		}
	}

	return ids
}

// ClientParams carries the inputs the client state machine needs.
type ClientParams struct {
	// Rand is the source of randomness for client random and ephemeral keys.
	Rand io.Reader

	// Time supplies the certificate verification time. If nil, time.Now is used.
	Time func() time.Time

	// KeyLogWriter optionally receives the NSS key log line for debugging.
	KeyLogWriter io.Writer

	// ServerName is the certificate identity, which can be an IP address.
	ServerName string

	// SNI is the DNS name to send in ClientHello, or empty to omit SNI.
	SNI string

	// OfferedSuites is the list of cipher suite IDs to offer. Must not be empty.
	OfferedSuites []uint16

	// RootCAs is the trust store for certificate verification. If nil, the
	// platform default is used.
	RootCAs *x509.CertPool

	// InsecureSkipVerify skips certificate verification when true.
	InsecureSkipVerify bool

	// VerifyPeerCertificate is called after normal cert verification.
	VerifyPeerCertificate func([][]byte, [][]*x509.Certificate) error

	// GOSTRoots is the trust store for GOST-signed server certificates.
	// It must be a []*x509gost.Certificate. Typed as any so the field's
	// signature does not force every importer of this package to depend on
	// x509gost; cert_gost.go type-asserts it.
	GOSTRoots any

	// GOSTIntermediates is an optional pool of GOST-signed intermediate CA
	// certificates used to bridge a GOST leaf to a root in GOSTRoots, mirroring
	// x509gost.VerifyOptions.GOSTIntermediates. Leave nil for a direct
	// leaf-signed-by-root (depth-1) chain. Like GOSTRoots it must be a
	// []*x509gost.Certificate and is typed as any so the field does not force
	// importers to depend on x509gost; cert_gost.go type-asserts it.
	GOSTIntermediates any

	// Certificates contains client certificates for mutual TLS authentication.
	// When the server sends a CertificateRequest, the first entry is offered.
	// If empty, an empty Certificate message is sent (which is legal per
	// RFC 5246 §7.4.6). If the server offers no signature algorithm the first
	// entry's key can sign with, the handshake fails.
	Certificates []ClientCertificate

	// RequireClientCertificate rejects a missing CertificateRequest. The
	// caller validates that Certificates is non-empty when this is set.
	RequireClientCertificate bool
}

// ClientState holds the mutable state for a client handshake.
type ClientState struct {
	params     ClientParams
	layer      *record.Layer
	transcript *Transcript

	clientRandom [32]byte
	serverRandom [32]byte
	suite        *suites.Suite
	masterSecret []byte

	// certReq is populated when the server sends a CertificateRequest during
	// the server flight (between Certificate and ServerHelloDone). It is nil
	// when no CertificateRequest was received. Phase 3 consults this field to
	// decide whether to emit a client Certificate + CertificateVerify.
	certReq *CertificateRequest

	// clientCertSent is true when sendClientCertificate emitted a non-empty
	// Certificate message. Step 8.5 in Handshake() only calls
	// sendCertificateVerify when this is true.
	clientCertSent bool

	// clientSigAlg is the SignatureAndHashAlgorithm chosen by selectClientSigAlg
	// for the CertificateVerify. Only valid when clientCertSent is true.
	clientSigAlg SigAndHash

	// gostLeaf holds the parsed *x509gost.Certificate for the server leaf when
	// the certificate is GOST-signed. Populated by parseAndVerifyLeaf; typed as
	// any so this struct's definition does not force an x509gost import on
	// every importer of the package.
	gostLeaf any

	// peerCertificates is the server's chain, leaf first, in stdlib shape.
	// Populated by recordPeerChain from the Certificate message.
	peerCertificates []*x509.Certificate

	// gostPeerCertificates is the same chain as []*x509gost.Certificate, kept
	// because the GOST view carries the GOST public key and signature details
	// that the stdlib view cannot represent. Typed as any for the same reason
	// as gostLeaf.
	gostPeerCertificates any

	// Set after handshake completes.
	done bool

	// hsBuf accumulates raw handshake-record payload bytes so readHandshakeRecord
	// can reassemble a handshake message that spans multiple TLS records and
	// de-frame multiple messages coalesced into one record (RFC 5246 §6.2.1).
	hsBuf []byte
}

// NewClientState creates a new client handshake state machine.
func NewClientState(layer *record.Layer, params ClientParams) *ClientState {
	return &ClientState{
		params:     params,
		layer:      layer,
		transcript: NewTranscript(),
	}
}

// Handshake runs the full TLS 1.2 client handshake.
// On success, layer is fully configured for application data.
// On failure, a fatal alert has been sent and the error is returned.
func (c *ClientState) Handshake() error {
	// Step 1: send ClientHello.
	err := c.sendClientHello()
	if err != nil {
		return err
	}

	// Step 2: receive ServerHello.
	err = c.recvServerHello()
	if err != nil {
		return err
	}

	// Step 3: receive Certificate.
	serverCert, serverCertMsg, err := c.recvCertificate()
	if err != nil {
		return err
	}

	// Step 4: receive optional ServerKeyExchange, optional CertificateRequest,
	// and ServerHelloDone. RFC 5246 §7.3 ordering: SKE (if any) must precede
	// CertificateRequest; each may appear at most once.
	serverKeyExchParams, err := c.recvServerFlight(serverCert)
	if err != nil {
		return err
	}

	if c.params.RequireClientCertificate && c.certReq == nil {
		return c.fatal(record.AlertHandshakeFailure, ErrClientCertNotRequested)
	}

	// Step 5: build the Exchange and compute pre-master secret.
	preMaster, ckeBody, err := c.computeKeyExchange(serverCert, serverKeyExchParams, serverCertMsg.RawCerts)
	if err != nil {
		return err
	}

	// Step 6: derive master secret.
	masterSecret, err := suites.MasterSecret(c.suite, preMaster, c.clientRandom[:], c.serverRandom[:])
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: master secret: %w", err))
	}

	c.masterSecret = masterSecret

	err = c.writeKeyLog()
	if err != nil {
		return c.fatal(record.AlertInternalError, err)
	}

	// Step 7: key expansion and protector assembly.
	km, sendProt, recvProt, err := c.expandKeys()
	if err != nil {
		return err
	}

	_ = km

	// The client's second flight — Certificate, ClientKeyExchange,
	// CertificateVerify, ChangeCipherSpec, Finished — leaves in one write at
	// Step 10.5. A server that rejects the client Certificate sends its alert
	// and closes as soon as it has read that first message; written message by
	// message, the rest of the flight then runs into the closed socket and the
	// handshake fails with a broken pipe instead of the server's alert.
	c.layer.BufferWrites()

	// Step 7.5: if the server sent a CertificateRequest, emit client Certificate
	// (possibly empty). Keep the selected algorithm for CertificateVerify.
	if c.certReq != nil {
		c.clientCertSent, err = c.sendClientCertificate()
		if err != nil {
			return err
		}
	}

	// Step 8: send ClientKeyExchange.
	cke := &ClientKeyExchange{Body: ckeBody}

	ckeEnv, err := MarshalMessage(cke)
	if err != nil {
		return c.fatal(record.AlertInternalError, err)
	}

	err = c.writeHandshakeMessage(ckeEnv)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: send ClientKeyExchange: %w", err))
	}

	c.transcript.Write(ckeEnv)

	// Step 8.5: emit CertificateVerify if a non-empty client Certificate was sent.
	// Invariant: CertVerify is emitted iff a non-empty client cert was emitted.
	if c.clientCertSent {
		err := c.sendCertificateVerify(c.clientSigAlg)
		if err != nil {
			return err
		}
	}

	// Step 9: send ChangeCipherSpec.
	err = c.layer.WriteRecord(record.ContentTypeChangeCipherSpec, []byte{1})
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: send CCS: %w", err))
	}

	// Install send protector.
	c.layer.ChangeCipherSpec(sendProt, nil)

	// Step 10: send Finished.
	transcriptHash, err := c.transcript.Sum(c.suite.PRF.Hash)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: transcript sum for client Finished: %w", err))
	}

	clientVerifyData, err := suites.FinishedVerifyData(c.suite, masterSecret, "client finished", transcriptHash)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: client finished verify_data: %w", err))
	}

	clientFinished := Finished{VerifyData: clientVerifyData}

	clientFinishedEnv, err := MarshalMessage(&clientFinished)
	if err != nil {
		return c.fatal(record.AlertInternalError, err)
	}

	err = c.writeHandshakeMessage(clientFinishedEnv)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: send client Finished: %w", err))
	}

	c.transcript.Write(clientFinishedEnv)

	// Step 10.5: send the flight queued since Step 7.5.
	err = c.layer.Flush()
	if err != nil {
		return fmt.Errorf("tls: send client flight: %w", err)
	}

	// No handshake bytes may straddle the ChangeCipherSpec boundary (RFC 5246
	// §6.2.1: handshake messages must not be interleaved with other record
	// types). If the server coalesced data after ServerHelloDone it is still
	// buffered here, and reading the CCS directly would skip past it.
	if len(c.hsBuf) != 0 {
		return c.fatal(record.AlertUnexpectedMessage, errInterleavedHandshake)
	}

	// Step 11: receive server ChangeCipherSpec (straight-line: read one record).
	recvCT, recvPayload, err := c.layer.ReadRecord()
	if err != nil {
		return c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: read server CCS: %w", err))
	}

	// The server's verdict on our flight lands here: a server that rejects
	// the client Certificate, or anything else it has just read, answers
	// with an alert instead of its ChangeCipherSpec. Report the alert — that
	// is the reason the handshake failed, not the record type it came in.
	if recvCT == record.ContentTypeAlert {
		return decodeRemoteAlert(recvPayload)
	}

	if recvCT != record.ContentTypeChangeCipherSpec {
		return c.fatal(record.AlertUnexpectedMessage,
			fmt.Errorf("%w, got content type %d", errExpectedCCS, recvCT))
	}

	if len(recvPayload) != 1 || recvPayload[0] != 1 {
		return c.fatal(record.AlertUnexpectedMessage, errMalformedCCS)
	}

	// Install recv protector after receiving server CCS.
	c.layer.ChangeCipherSpec(nil, recvProt)

	// Step 12: receive server Finished.
	serverFinishedType, serverFinishedPayload, err := c.readHandshakeRecord()
	if err != nil {
		return c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: read server Finished: %w", err))
	}

	if serverFinishedType != TypeFinished {
		return c.fatal(record.AlertUnexpectedMessage,
			fmt.Errorf("%w, got type %d", errExpectedFinished, serverFinishedType))
	}

	serverFinishedMsg, _, err := ParseMessage(buildEnvelope(TypeFinished, serverFinishedPayload))
	if err != nil {
		return c.fatal(record.AlertDecryptError, fmt.Errorf("tls: parse server Finished: %w", err))
	}

	serverFinished, ok := serverFinishedMsg.(*Finished)
	if !ok {
		return c.fatal(record.AlertDecryptError, fmt.Errorf("%w %T", errUnexpectedFinishedType, serverFinishedMsg))
	}

	// Compute expected server Finished using transcript BEFORE the server Finished message.
	serverTranscriptHash, err := c.transcript.Sum(c.suite.PRF.Hash)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: transcript sum for server Finished: %w", err))
	}

	expectedServerVerifyData, err := suites.FinishedVerifyData(
		c.suite, masterSecret, "server finished", serverTranscriptHash,
	)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: server finished verify_data: %w", err))
	}

	if !suites.EqualVerifyData(serverFinished.VerifyData, expectedServerVerifyData) {
		return c.fatal(record.AlertDecryptError, errFinishedMismatch)
	}

	c.transcript.Write(buildEnvelope(TypeFinished, serverFinishedPayload))

	c.done = true

	return nil
}

// Independent configs can share a writer, so a per-config lock would not suffice.
var keyLogMu sync.Mutex

func (c *ClientState) writeKeyLog() error {
	if c.params.KeyLogWriter == nil {
		return nil
	}

	line := fmt.Appendf(nil, "CLIENT_RANDOM %x %x\n", c.clientRandom[:], c.masterSecret)

	keyLogMu.Lock()
	defer keyLogMu.Unlock()

	n, err := c.params.KeyLogWriter.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}

	if err != nil {
		return fmt.Errorf("tls: failed to write to key log: %w", err)
	}

	return nil
}

// sendClientHello builds and sends the ClientHello message.
func (c *ClientState) sendClientHello() error {
	var random [32]byte

	_, err := io.ReadFull(c.params.Rand, random[:])
	if err != nil {
		return fmt.Errorf("tls: generate client random: %w", err)
	}

	c.clientRandom = random

	hello := &ClientHello{
		Version:            tlsVersion12,
		Random:             random,
		SessionID:          nil,
		CipherSuites:       c.params.OfferedSuites,
		CompressionMethods: []uint8{hostNameType},
		ServerName:         c.params.SNI,
		SupportedGroups: []uint16{
			0x001D, // X25519.
			0x0017, // secp256r1 (P-256).
			0x0018, // secp384r1 (P-384).
			0x0019, // secp521r1 (P-521).
			0x0100, // ffdhe2048 (RFC 7919).
			0x0101, // ffdhe3072 (RFC 7919).
		},
		ECPointFormats:       []uint8{hostNameType}, // uncompressed only.
		SignatureAlgorithms:  clientSigAlgsAdvertised,
		ExtendedMasterSecret: false, // deferred: see Phase 10
		RenegotiationInfo:    true,  // RFC 5746 initial handshake marker.
	}

	env, err := MarshalMessage(hello)
	if err != nil {
		return c.fatal(record.AlertInternalError, err)
	}

	err = c.writeHandshakeMessage(env)
	if err != nil {
		return fmt.Errorf("tls: send ClientHello: %w", err)
	}

	c.transcript.Write(env)

	return nil
}

// recvServerHello reads and validates the ServerHello.
func (c *ClientState) recvServerHello() error {
	msgType, payload, err := c.readHandshakeRecord()
	if err != nil {
		return c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: read ServerHello: %w", err))
	}

	if msgType != TypeServerHello {
		return c.fatal(record.AlertUnexpectedMessage,
			fmt.Errorf("%w, got type %d", errExpectedServerHello, msgType))
	}

	msg, _, err := ParseMessage(buildEnvelope(TypeServerHello, payload))
	if err != nil {
		return c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: parse ServerHello: %w", err))
	}

	serverHello, ok := msg.(*ServerHello)
	if !ok {
		return c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("%w %T", errUnexpectedSHType, msg))
	}

	// Verify version = TLS 1.2.
	if serverHello.Version != tlsVersion12 {
		return c.fatal(record.AlertProtocolVersion,
			fmt.Errorf("%w 0x%04x, want 0x%04x", errBadVersion, serverHello.Version, tlsVersion12))
	}

	// Verify the chosen cipher suite was offered.
	offered := slices.Contains(c.params.OfferedSuites, serverHello.CipherSuite)
	if !offered {
		return c.fatal(record.AlertIllegalParameter,
			fmt.Errorf("%w 0x%04x", errSuiteNotOffered, serverHello.CipherSuite))
	}

	// Look up the suite.
	suite, ok := suites.Lookup(serverHello.CipherSuite)
	if !ok {
		return c.fatal(record.AlertIllegalParameter,
			fmt.Errorf("%w 0x%04x", errUnknownSuite, serverHello.CipherSuite))
	}

	c.suite = suite

	// Verify compression = null.
	if serverHello.CompressionMethod != 0 {
		return c.fatal(record.AlertIllegalParameter,
			fmt.Errorf("%w %d", errNonNullCompression, serverHello.CompressionMethod))
	}

	// Server extensions must be a subset of what we offered (RFC 5246 §7.4.1.4).
	// extended_master_secret is never offered; reject it with a specific error.
	if serverHello.ExtendedMasterSecret {
		return c.fatal(record.AlertUnsupportedExtension, errUnexpectedEMS)
	}

	offeredExt := map[uint16]bool{
		extSupportedGroups:     true,
		extECPointFormats:      true,
		extSignatureAlgorithms: true,
		extRenegotiationInfo:   true,
	}
	if c.params.SNI != "" {
		offeredExt[extServerName] = true
	}

	for _, extType := range serverHello.ExtensionTypes {
		if !offeredExt[extType] {
			return c.fatal(record.AlertUnsupportedExtension,
				fmt.Errorf("%w 0x%04x", errSHUnofferedExt, extType))
		}
	}

	c.serverRandom = serverHello.Random

	c.transcript.Write(buildEnvelope(TypeServerHello, payload))

	return nil
}

// recvCertificate reads and validates the server Certificate message.
func (c *ClientState) recvCertificate() (*x509.Certificate, *Certificate, error) {
	msgType, payload, err := c.readHandshakeRecord()
	if err != nil {
		return nil, nil, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: read Certificate: %w", err))
	}

	if msgType != TypeCertificate {
		return nil, nil, c.fatal(record.AlertUnexpectedMessage,
			fmt.Errorf("%w, got type %d", errExpectedCertificate, msgType))
	}

	msg, _, err := ParseMessage(buildEnvelope(TypeCertificate, payload))
	if err != nil {
		return nil, nil, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: parse Certificate: %w", err))
	}

	certMsg, ok := msg.(*Certificate)
	if !ok {
		return nil, nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("%w %T", errUnexpectedCertType, msg))
	}

	if len(certMsg.RawCerts) == 0 {
		return nil, nil, c.fatal(record.AlertBadCertificate, errEmptyCertList)
	}

	// Parse the whole chain up front, before verification decides what to do
	// with it. Like crypto/tls, a certificate the peer sent that does not parse
	// is a protocol error even under InsecureSkipVerify: the bytes are
	// malformed, which is a different question from whether they are trusted.
	err = c.recordPeerChain(certMsg.RawCerts)
	if err != nil {
		return nil, nil, c.fatal(record.AlertBadCertificate, fmt.Errorf("tls: %w", err))
	}

	// Parse the leaf certificate and verify the chain. parseAndVerifyLeaf is
	// x509gost-aware: GOST-signed certs are parsed/verified via x509gost, other
	// certs fall back to stdlib x509.
	leafCert, verifiedChains, err := parseAndVerifyChain(c, certMsg.RawCerts)
	if err != nil {
		return nil, nil, c.fatal(record.AlertBadCertificate, fmt.Errorf("tls: %w", err))
	}

	if c.params.VerifyPeerCertificate != nil {
		err := c.params.VerifyPeerCertificate(certMsg.RawCerts, verifiedChains)
		if err != nil {
			return nil, nil, c.fatal(record.AlertBadCertificate,
				fmt.Errorf("tls: VerifyPeerCertificate: %w", err))
		}
	}

	c.transcript.Write(buildEnvelope(TypeCertificate, payload))

	return leafCert, certMsg, nil
}

// recvServerFlight reads the server flight after Certificate:
// an optional ServerKeyExchange, an optional CertificateRequest, and the
// mandatory ServerHelloDone. RFC 5246 §7.3 ordering is enforced:
//   - ServerKeyExchange (if present) must appear before CertificateRequest.
//   - Each message may appear at most once.
//
// On success, serverKeyExchParams holds the opaque SKE params (nil if no SKE
// was received) and c.certReq is set if a CertificateRequest was received.
// The post-loop SKE-required check enforces that suites needing SKE (ECDHE,
// DHE) actually received one.
func (c *ClientState) recvServerFlight(serverCert *x509.Certificate) (serverKeyExchParams []byte, err error) {
	var sawSKE, sawCertReq bool

flight:
	for {
		ct, payload, err := c.readHandshakeRecord()
		if err != nil {
			return nil, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: read server flight: %w", err))
		}

		switch ct {
		case TypeServerKeyExchange:
			if sawSKE {
				return nil, c.fatal(record.AlertUnexpectedMessage, errDuplicateSKE)
			}

			if sawCertReq {
				return nil, c.fatal(record.AlertUnexpectedMessage, errSKEAfterCertReq)
			}

			sawSKE = true

			msg, _, err := ParseMessage(buildEnvelope(TypeServerKeyExchange, payload))
			if err != nil {
				return nil, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: parse ServerKeyExchange: %w", err))
			}

			ske, ok := msg.(*ServerKeyExchange)
			if !ok {
				return nil, c.fatal(record.AlertHandshakeFailure,
					fmt.Errorf("%w %T", errUnexpectedSKEType, msg))
			}

			c.transcript.Write(buildEnvelope(TypeServerKeyExchange, payload))

			serverKeyExchParams, err = c.verifyServerKeyExchange(ske.Body, serverCert)
			if err != nil {
				return nil, err
			}

		case TypeCertificateRequest:
			if sawCertReq {
				return nil, c.fatal(record.AlertUnexpectedMessage, errDuplicateCertReq)
			}

			sawCertReq = true

			msg, _, err := ParseMessage(buildEnvelope(TypeCertificateRequest, payload))
			if err != nil {
				return nil, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: parse CertificateRequest: %w", err))
			}

			certReq, ok := msg.(*CertificateRequest)
			if !ok {
				return nil, c.fatal(record.AlertHandshakeFailure,
					fmt.Errorf("%w %T", errUnexpectedCertReqType, msg))
			}

			c.certReq = certReq
			c.transcript.Write(buildEnvelope(TypeCertificateRequest, payload))

		case TypeServerHelloDone:
			_, _, err := ParseMessage(buildEnvelope(TypeServerHelloDone, payload))
			if err != nil {
				return nil, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("tls: parse ServerHelloDone: %w", err))
			}

			c.transcript.Write(buildEnvelope(TypeServerHelloDone, payload))

			// SHD is the terminal message of the server flight.
			break flight

		case TypeHelloRequest,
			TypeClientHello,
			TypeServerHello,
			TypeCertificate,
			TypeCertificateVerify,
			TypeClientKeyExchange,
			TypeFinished:
			fallthrough
		default:
			return nil, c.fatal(record.AlertUnexpectedMessage,
				fmt.Errorf("%w %d in server flight", errUnexpectedFlightMsg, ct))
		}
	}

	// Post-loop: enforce that ECDHE and DHE suites received a ServerKeyExchange.
	if !sawSKE {
		switch c.suite.KX {
		case suites.KexRSA, suites.KexGOST2001, suites.KexGOST2012_256, suites.KexGOST2018_256:
			// No ServerKeyExchange expected — server cert carries the static
			// key material (RSA transport, or VKO/key-transport per RFC 9189 §4 /
			// RFC 9367 — GOST 2018 is key-transport, server cert provides the
			// recipient public key for kexp15 wrapping).
		case suites.KexDHE, suites.KexECDHE:
			return nil, c.fatal(record.AlertUnexpectedMessage,
				fmt.Errorf("%w for %s", errSKERequired, c.suite.Name))
		}
	}

	return serverKeyExchParams, nil
}

// verifyServerKeyExchange verifies the ServerKeyExchange signature and
// returns the opaque server params that will be passed to the key exchange.
// For ECDHE: returns the curve_type || named_curve || point section (without signature).
// For DHE: returns the dh_p || dh_g || dh_Ys section (without signature).
func (c *ClientState) verifyServerKeyExchange(body []byte, cert *x509.Certificate) ([]byte, error) {
	switch c.suite.KX {
	case suites.KexECDHE:
		return c.verifyECDHEServerKeyExchange(body, cert)
	case suites.KexDHE:
		return c.verifyDHEServerKeyExchange(body, cert)
	case suites.KexRSA, suites.KexGOST2001, suites.KexGOST2012_256, suites.KexGOST2018_256:
		fallthrough
	default:
		return nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("%w (suite %s, KX=%d)", errUnexpectedSKE, c.suite.Name, c.suite.KX))
	}
}

// verifyECDHEServerKeyExchange parses and verifies an ECDHE ServerKeyExchange.
// Wire format per RFC 4492 §5.4:
//
//	ECCurveType curve_type  (1 byte, must be 3 = named_curve)
//	NamedCurve named_curve  (2 bytes)
//	uint8 point_len
//	ECPoint point           (point_len bytes)
//	SignatureAndHashAlgorithm  (2 bytes)
//	uint16 sig_len
//	signature               (sig_len bytes)
func (c *ClientState) verifyECDHEServerKeyExchange(body []byte, cert *x509.Certificate) ([]byte, error) {
	const minECDHEBodyLen = 4

	if len(body) < minECDHEBodyLen {
		return nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("%w: %d bytes", errECDHESKETooShort, len(body)))
	}

	curveType := body[0]
	if curveType != curveTypeNamed {
		return nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("%w %d", errECDHEUnsupportedCT, curveType))
	}

	namedCurve := binary.BigEndian.Uint16(body[1:3])
	pointLen := int(body[3])

	// sig section must have at least hashAlg + sigAlg.
	const sigSectionMin = 2

	if len(body) < minECDHEBodyLen+pointLen+sigSectionMin {
		return nil, c.fatal(record.AlertHandshakeFailure, errECDHEBodyTruncated)
	}

	// server params = curve_type || named_curve || point_len || point (for the key exchange).
	serverParams := body[:minECDHEBodyLen+pointLen]

	// Parse signature.
	sigData := body[minECDHEBodyLen+pointLen:]

	const sigDataMin = 4

	if len(sigData) < sigDataMin {
		return nil, c.fatal(record.AlertHandshakeFailure, errECDHESigSectionShort)
	}

	hashAlg := sigData[0]
	sigAlg := sigData[1]
	sigLen := int(binary.BigEndian.Uint16(sigData[2:4]))

	if len(sigData) < sigDataMin+sigLen {
		return nil, c.fatal(record.AlertHandshakeFailure, errECDHESigTruncated)
	}

	sig := sigData[sigDataMin : sigDataMin+sigLen]

	// The server MUST sign with an algorithm we advertised (RFC 5246 §7.4.1.4.1).
	if !sigAlgAdvertised(hashAlg, sigAlg) {
		return nil, c.fatal(record.AlertIllegalParameter,
			fmt.Errorf("%w: hash=0x%02x sig=0x%02x", errSKEUnadvertisedSigAlg, hashAlg, sigAlg))
	}

	// Build signed data: clientRandom || serverRandom || curve_type || named_curve || point_len || point
	// (RFC 4492 §5.4: the signature covers client_random + server_random + ServerECDHParams)
	// ServerECDHParams is the entire params section: curve_type || named_curve || public.
	const twoRandoms = 32 + 32

	signed := make([]byte, twoRandoms+len(serverParams))
	copy(signed[:32], c.clientRandom[:])
	copy(signed[32:64], c.serverRandom[:])
	copy(signed[64:], serverParams)

	err := verifySignature(cert, hashAlg, sigAlg, signed, sig)
	if err != nil {
		return nil, c.fatal(record.AlertDecryptError,
			fmt.Errorf("tls: ECDHE ServerKeyExchange signature verification: %w", err))
	}

	// named_curve is not in the 4-byte point header; for ke.ECDHEExchange we need:
	// curve_type (1) || named_curve (2) || point_len (1) || point (point_len).
	_ = namedCurve

	return serverParams, nil
}

// verifyDHEServerKeyExchange parses and verifies a DHE ServerKeyExchange.
// Wire format per RFC 5246 §7.4.3:
//
//	dh_p  opaque<1..2^16-1>   (2-byte length prefix)
//	dh_g  opaque<1..2^16-1>   (2-byte length prefix)
//	dh_Ys opaque<1..2^16-1>   (2-byte length prefix)
//	SignatureAndHashAlgorithm  (2 bytes)
//	uint16 sig_len
//	signature                  (sig_len bytes)
func (c *ClientState) verifyDHEServerKeyExchange(body []byte, cert *x509.Certificate) ([]byte, error) {
	// Parse dh_p, dh_g, dh_Ys (2-byte length-prefixed each).
	// Content is not needed; only rest (for serverParams boundary) is used.
	rest, err := readU16LenPrefixedBuf(body)
	if err != nil {
		return nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("tls: DHE ServerKeyExchange: parse dh_p: %w", err))
	}

	rest, err = readU16LenPrefixedBuf(rest)
	if err != nil {
		return nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("tls: DHE ServerKeyExchange: parse dh_g: %w", err))
	}

	rest, err = readU16LenPrefixedBuf(rest)
	if err != nil {
		return nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("tls: DHE ServerKeyExchange: parse dh_Ys: %w", err))
	}

	// serverParams is everything before the signature.
	serverParamsLen := len(body) - len(rest)
	serverParams := body[:serverParamsLen]

	// Parse signature.
	const sigSectionMin = 4

	if len(rest) < sigSectionMin {
		return nil, c.fatal(record.AlertHandshakeFailure, errDHESigSectionShort)
	}

	hashAlg := rest[0]
	sigAlg := rest[1]
	sigLen := int(binary.BigEndian.Uint16(rest[2:4]))

	if len(rest) < sigSectionMin+sigLen {
		return nil, c.fatal(record.AlertHandshakeFailure, errDHESigTruncated)
	}

	sig := rest[sigSectionMin : sigSectionMin+sigLen]

	// The server MUST sign with an algorithm we advertised (RFC 5246 §7.4.1.4.1).
	if !sigAlgAdvertised(hashAlg, sigAlg) {
		return nil, c.fatal(record.AlertIllegalParameter,
			fmt.Errorf("%w: hash=0x%02x sig=0x%02x", errSKEUnadvertisedSigAlg, hashAlg, sigAlg))
	}

	// Signed data: clientRandom || serverRandom || ServerDHParams.
	const twoRandoms = 32 + 32

	signed := make([]byte, twoRandoms+len(serverParams))
	copy(signed[:32], c.clientRandom[:])
	copy(signed[32:64], c.serverRandom[:])
	copy(signed[64:], serverParams)

	err = verifySignature(cert, hashAlg, sigAlg, signed, sig)
	if err != nil {
		return nil, c.fatal(record.AlertDecryptError,
			fmt.Errorf("tls: DHE ServerKeyExchange signature verification: %w", err))
	}

	return serverParams, nil
}

// readU16LenPrefixedBuf skips a uint16-length-prefixed field from buf,
// returning only the remaining bytes after the field (the content is discarded).
func readU16LenPrefixedBuf(buf []byte) (rest []byte, err error) {
	const prefixLen = 2

	if len(buf) < prefixLen {
		return nil, fmt.Errorf("%w, have %d", errU16PrefixTruncated, len(buf))
	}

	n := int(binary.BigEndian.Uint16(buf[:2]))

	buf = buf[prefixLen:]

	if len(buf) < n {
		return nil, fmt.Errorf("%w: need %d bytes, have %d", errU16BodyTruncated, n, len(buf))
	}

	return buf[n:], nil
}

// verifySignature verifies a TLS 1.2 digital signature over signed using
// cert's public key. hashAlg and sigAlg are the RFC 5246 algorithm byte values.
func verifySignature(cert *x509.Certificate, hashAlg, sigAlg uint8, signed, sig []byte) error {
	// Use hashForSigAlg — single source of truth for the hash-byte dispatch.
	cryptoHash, err := hashForSigAlg(hashAlg)
	if err != nil {
		return err
	}

	h := cryptoHash.New()
	h.Write(signed)

	digest := h.Sum(nil)

	switch sigAlg {
	case sigAlgRSA:
		rsaPub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w (got %T)", errCertNotRSA, cert.PublicKey)
		}

		return verifyRSASignature(rsaPub, hashAlg, digest, sig)
	case sigAlgECDSA:
		ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w (got %T)", errCertNotECDSA, cert.PublicKey)
		}

		return verifyECDSASignature(ecPub, digest, sig)
	default:
		return fmt.Errorf("%w 0x%02x", errUnsupportedSigAlg, sigAlg)
	}
}

// computeKeyExchange runs the key exchange for the chosen suite.
// Returns (preMaster, ckeBody, error).
func (c *ClientState) computeKeyExchange(
	cert *x509.Certificate, serverParams []byte, rawCerts [][]byte,
) ([]byte, []byte, error) {
	var exchange ke.Exchange

	switch c.suite.KX {
	case suites.KexECDHE:
		exchange = ke.NewECDHEExchangeWithRand(c.params.Rand)
	case suites.KexDHE:
		exchange = ke.NewDHEExchange(nil)
	case suites.KexRSA:
		rsaPub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, nil, c.fatal(record.AlertBadCertificate,
				fmt.Errorf("%w (got %T)", errRSAKeyExpected, cert.PublicKey))
		}

		exchange = ke.NewRSAExchangeWithRand(c.params.Rand, rsaPub)
	case suites.KexGOST2001, suites.KexGOST2012_256, suites.KexGOST2018_256:
		e, err := buildGOSTExchange(c)
		if err != nil {
			return nil, nil, c.fatal(record.AlertHandshakeFailure, err)
		}

		exchange = e
	default:
		return nil, nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("%w %d for suite %s", errUnknownKXKind, c.suite.KX, c.suite.Name))
	}

	_ = rawCerts

	ckeBody, preMaster, err := exchange.ClientKeyExchange(serverParams)
	if err != nil {
		return nil, nil, c.fatal(record.AlertHandshakeFailure,
			fmt.Errorf("tls: ClientKeyExchange: %w", err))
	}

	return preMaster, ckeBody, nil
}

// hashForSigAlg maps a TLS hash algorithm byte (RFC 5246 §7.4.1.4.1) to the
// corresponding crypto.Hash. Used by both verifySignature and the sign path in
// sendCertificateVerify.
func hashForSigAlg(hashByte uint8) (crypto.Hash, error) {
	switch hashByte {
	case sigHashSHA1:
		return crypto.SHA1, nil
	case sigHashByte:
		return crypto.SHA256, nil
	case sigHashSHA384:
		return crypto.SHA384, nil
	case sigHashSHA512:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("%w 0x%02x", errUnsupportedHashAlg, hashByte)
	}
}

// selectClientSigAlg iterates clientAuthSigAlgs and returns the first entry
// that:
//  1. Appears in c.certReq.SupportedSignatureAlgs, and
//  2. Is compatible with c.params.Certificates[0].PrivateKey.
//
// Compatibility rules:
//   - *rsa.PrivateKey → sig 0x01 (rsa_pkcs1)
//   - *ecdsa.PrivateKey with P-256 → {hash 0x04, sig 0x03} (sha256+ecdsa)
//   - *ecdsa.PrivateKey with P-384 → {hash 0x05, sig 0x03} (sha384+ecdsa)
//   - *ecdsa.PrivateKey with P-521 → {hash 0x06, sig 0x03} (sha512+ecdsa)
//   - crypto.Signer with a GOST R 34.10-2012 public key: 256-bit → 0x0840 or 0xeeee;
//     512-bit → 0x0841 or 0xefef
//
// Returns (alg, true) on match; (zero, false) when no match is possible.
func (c *ClientState) selectClientSigAlg() (SigAndHash, bool) {
	if c.certReq == nil || len(c.params.Certificates) == 0 {
		return SigAndHash{}, false
	}

	key := c.params.Certificates[0].PrivateKey

	// Determine which (hash, sig) combinations the key supports.
	keyCompatible := func(alg SigAndHash) bool {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			_ = k
			return alg.Sig == sigAlgRSA
		case *ecdsa.PrivateKey:
			if alg.Sig != sigAlgECDSA {
				return false
			}

			switch k.Curve {
			case elliptic.P256():
				return alg.Hash == sigHashByte // sha256.
			case elliptic.P384():
				return alg.Hash == sigHashSHA384 // sha384.
			case elliptic.P521():
				return alg.Hash == sigHashSHA512 // sha512.
			}

			return false
		case crypto.Signer:
			return gostKeyFits(k, alg)
		default:
			return false
		}
	}

	// Build a set of server-supported algs for O(1) lookup.
	serverHas := make(map[SigAndHash]bool, len(c.certReq.SupportedSignatureAlgs))
	for _, sa := range c.certReq.SupportedSignatureAlgs {
		serverHas[sa] = true
	}

	// Iterate our list in order of preference; return the first match.
	for _, alg := range clientAuthSigAlgs {
		if serverHas[alg] && keyCompatible(alg) {
			return alg, true
		}
	}

	return SigAndHash{}, false
}

// sendClientCertificate emits the client Certificate handshake message.
//
//   - If len(c.params.Certificates) == 0: emits an empty Certificate message
//     and returns (false, nil).
//   - If selectClientSigAlg finds no algorithm for Certificates[0].PrivateKey:
//     sends a handshake_failure alert and returns errNoClientSigAlg.
//   - Otherwise: emits a Certificate carrying Certificates[0].RawChain in full
//     (leaf first, then intermediates) and returns (true, nil).
//
// The second case diverges from crypto/tls, which sends an empty Certificate
// there and goes on without client authentication. A configured client
// certificate that the server's request cannot be met with is a
// misconfiguration to report: a server that only requests a certificate would
// otherwise accept the connection as anonymous without either side noticing,
// and one that requires it would fail with an alert that names neither the
// key nor the algorithms.
//
// The message is appended to the transcript when it is sent.
func (c *ClientState) sendClientCertificate() (sent bool, err error) {
	var certMsg *Certificate

	if len(c.params.Certificates) == 0 {
		// Empty Certificate — legal per RFC 5246 §7.4.6.
		certMsg = &Certificate{}
	} else {
		alg, algOK := c.selectClientSigAlg()
		if !algOK {
			var offered []SigAndHash
			if c.certReq != nil {
				offered = c.certReq.SupportedSignatureAlgs
			}

			return false, c.fatal(record.AlertHandshakeFailure, fmt.Errorf("%w (%s key; server offers %s)",
				errNoClientSigAlg, describeClientKey(c.params.Certificates[0].PrivateKey), formatSigAlgs(offered)))
		}

		c.clientSigAlg = alg
		certMsg = &Certificate{
			RawCerts: c.params.Certificates[0].RawChain,
		}

		sent = true
	}

	env, marshalErr := MarshalMessage(certMsg)
	if marshalErr != nil {
		return false, c.fatal(record.AlertInternalError, marshalErr)
	}

	writeErr := c.writeHandshakeMessage(env)
	if writeErr != nil {
		return false, c.fatal(record.AlertInternalError, fmt.Errorf("tls: send client Certificate: %w", writeErr))
	}

	c.transcript.Write(env)

	return sent, nil
}

// describeClientKey names the type of a client private key for error
// messages: "RSA", "ECDSA P-256", "GOST R 34.10-2012 256-bit" and so on.
func describeClientKey(key crypto.PrivateKey) string {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return "RSA"
	case *ecdsa.PrivateKey:
		if k.Curve == nil || k.Params() == nil {
			return "ECDSA"
		}

		return "ECDSA " + k.Params().Name
	case crypto.Signer:
		if bits := gostKeyBits(k); bits != 0 {
			return fmt.Sprintf("GOST R 34.10-2012 %d-bit", bits)
		}
	}

	return fmt.Sprintf("%T", key)
}

// sendCertificateVerify signs the current transcript with the client's private
// key using alg, emits the CertificateVerify message, and appends it to the
// transcript.
//
// The digest is computed over the transcript *before* the CertificateVerify
// itself is appended (invariant per RFC 5246 §7.4.8).
func (c *ClientState) sendCertificateVerify(alg SigAndHash) error {
	key := c.params.Certificates[0].PrivateKey

	var (
		sig []byte
		err error
	)

	if gostKey, ok := key.(crypto.Signer); ok && gostSigAlgKeyBits(alg) != 0 {
		sig, err = c.signGOSTCertificateVerify(gostKey, alg)
	} else {
		sig, err = c.signCertificateVerify(key, alg)
	}

	if err != nil {
		return c.fatal(record.AlertInternalError, err)
	}

	cv := &CertificateVerify{Algorithm: alg, Signature: sig}

	env, err := MarshalMessage(cv)
	if err != nil {
		return c.fatal(record.AlertInternalError, err)
	}

	err = c.writeHandshakeMessage(env)
	if err != nil {
		return c.fatal(record.AlertInternalError, fmt.Errorf("tls: send CertificateVerify: %w", err))
	}

	c.transcript.Write(env)

	return nil
}

// signCertificateVerify signs the transcript with an RSA or ECDSA key using
// alg and returns the signature.
func (c *ClientState) signCertificateVerify(key crypto.PrivateKey, alg SigAndHash) ([]byte, error) {
	cryptoHash, err := hashForSigAlg(alg.Hash)
	if err != nil {
		return nil, fmt.Errorf("tls: CertificateVerify: %w", err)
	}

	digest, err := c.transcript.Sum(cryptoHash.New)
	if err != nil {
		return nil, fmt.Errorf("tls: CertificateVerify transcript sum: %w", err)
	}

	switch k := key.(type) {
	case *rsa.PrivateKey:
		sig, err := rsa.SignPKCS1v15(c.params.Rand, k, cryptoHash, digest)
		if err != nil {
			return nil, fmt.Errorf("tls: CertificateVerify RSA sign: %w", err)
		}

		return sig, nil
	case *ecdsa.PrivateKey:
		sig, err := ecdsa.SignASN1(c.params.Rand, k, digest)
		if err != nil {
			return nil, fmt.Errorf("tls: CertificateVerify ECDSA sign: %w", err)
		}

		return sig, nil
	default:
		return nil, fmt.Errorf("%w %T", errUnsupportedKeyType, key)
	}
}

// expandKeys derives the key material and constructs send/recv Protectors.
func (c *ClientState) expandKeys() (*suites.KeyMaterial, record.Protector, record.Protector, error) {
	// For CBC suites: FixedIVLen in the suite is 16 (block size), but TLS 1.2 CBC
	// uses a random per-record IV, not one from key expansion. We temporarily zero
	// FixedIVLen for key expansion purposes.
	//
	// AEAD suites and GOST 28147-89 CNT both draw the implicit IV from the
	// key block (AEAD salt for GCM/ChaCha20; RFC 9189 §4.2 fixed IV for GOST CNT).
	// The RFC 9367 Kuznyechik/Magma CTR+OMAC suites are also marked AEAD=true
	// (integrated MAC) so they share the AEAD path here.
	ivLen := c.suite.Cipher.FixedIVLen
	// For non-AEAD stream-like or stream+MAC ciphers (GOST28147-CNT,
	// KUZNYECHIK-CTR-OMAC, MAGMA-CTR-OMAC) the implicit IV comes from the
	// key block. For CBC suites it does not — IV is a random per-record
	// explicit nonce. Treat only CBC as "no IV in key block".
	isCBC := !c.suite.Cipher.AEAD &&
		c.suite.Cipher.Name != "GOST28147-CNT" &&
		c.suite.Cipher.Name != "KUZNYECHIK-CTR-OMAC" &&
		c.suite.Cipher.Name != "MAGMA-CTR-OMAC"
	if isCBC {
		ivLen = 0
	}

	// Compute total key material needed (2 = client side + server side).
	const sides = 2

	macKeyLen := c.suite.MAC.KeyLen
	encKeyLen := c.suite.Cipher.KeyLen
	totalLen := sides*macKeyLen + sides*encKeyLen + sides*ivLen

	if totalLen == 0 {
		return nil, nil, nil, c.fatal(record.AlertInternalError,
			fmt.Errorf("%w %s", errKeyExpansionZero, c.suite.Name))
	}

	// Use KeyExpansion. Note: KeyExpansion in suites uses suite.Cipher.FixedIVLen
	// directly. For CBC suites we need to override; compute manually.
	km, err := expandKeysManual(c.suite, c.masterSecret, c.clientRandom[:], c.serverRandom[:], ivLen)
	if err != nil {
		return nil, nil, nil, c.fatal(record.AlertInternalError,
			fmt.Errorf("tls: key expansion: %w", err))
	}

	sendProt, err := buildProtector(c.suite, km.ClientEncKey, km.ClientMACKey, km.ClientIV, c.params.Rand)
	if err != nil {
		return nil, nil, nil, c.fatal(record.AlertInternalError,
			fmt.Errorf("tls: build send protector: %w", err))
	}

	recvProt, err := buildProtector(c.suite, km.ServerEncKey, km.ServerMACKey, km.ServerIV, c.params.Rand)
	if err != nil {
		return nil, nil, nil, c.fatal(record.AlertInternalError,
			fmt.Errorf("tls: build recv protector: %w", err))
	}

	return km, sendProt, recvProt, nil
}

// fatal sends a fatal alert and returns an error wrapping the cause.
func (c *ClientState) fatal(alertDesc uint8, cause error) error {
	// Send whatever part of a flight is still queued first: the alert is
	// sealed with the next sequence number, so the records before it have to
	// reach the peer too. Then the alert itself goes out unbuffered.
	_ = c.layer.Flush()

	alertBody := record.EncodeAlert(record.AlertLevelFatal, alertDesc)
	// Best effort: ignore write error since we're already in an error path.
	_ = c.layer.WriteRecord(record.ContentTypeAlert, alertBody)

	return cause
}

// decodeRemoteAlert turns the payload of an alert record the server sent where
// the handshake expected something else into the error Handshake returns.
//
// The error has the shape crypto/tls gives a peer's alert: a *net.OpError with
// Op "remote error" around the alert, reading "remote error: tls: handshake
// failure". Code that tells a peer's rejection apart from a local failure by
// that shape keeps working when it swaps crypto/tls for this package, and the
// message names what the server objected to.
func decodeRemoteAlert(payload []byte) error {
	const alertLen = 2

	if len(payload) < alertLen {
		return errAlertRecordTruncated
	}

	level, desc := record.DecodeAlert(payload)

	return &net.OpError{
		Op:  "remote error",
		Err: &record.RemoteAlertError{Level: level, Description: desc},
	}
}

// writeHandshakeMessage sends one marshaled handshake envelope, splitting it
// over as many records as it takes.
//
// RFC 5246 §6.2.1 caps a TLSPlaintext fragment at 2^14 bytes and lets a single
// handshake message span several records; record.Layer.WriteRecord enforces the
// cap but never fragments, so the split has to happen here. Until it did, the
// two directions disagreed: readHandshakeRecord reassembles a message of up to
// maxHandshakeMsg from consecutive records, while the send path could not emit
// anything past 2^14 bytes at all — reachable in practice by a client
// Certificate carrying a full chain.
//
// The transcript is deliberately not this function's business: fragmentation is
// a wire-framing concern and the transcript always hashes the whole envelope,
// so callers keep feeding env to c.transcript themselves. Errors come back raw
// for the same reason — each caller wraps them with its own message and sends
// its own alert.
func (c *ClientState) writeHandshakeMessage(env []byte) error {
	const maxChunk = 1 << 14 // 16384 bytes.

	for len(env) > 0 {
		chunk := env
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}

		err := c.layer.WriteRecord(record.ContentTypeHandshake, chunk)
		if err != nil {
			return err
		}

		env = env[len(chunk):]
	}

	return nil
}

// maxHandshakeMsg bounds a single reassembled handshake message body. A
// legitimate message (including a large certificate chain) fits comfortably; the
// cap stops a peer from forcing unbounded buffering with an oversized declared
// length. It matches the transcript accumulation bound.
const maxHandshakeMsg = 256 * 1024

// readHandshakeRecord returns the next complete handshake message. It reassembles
// a message that spans multiple TLS records and de-frames multiple messages
// coalesced into a single record (RFC 5246 §6.2.1), buffering raw handshake
// bytes in c.hsBuf across calls. Alert records are decoded and returned as
// errors; a non-handshake record arriving while a partial handshake message is
// buffered is an interleaving violation.
func (c *ClientState) readHandshakeRecord() (Type, []byte, error) {
	const hsHdrLen = 4

	for {
		// Return a complete message that is already buffered.
		if len(c.hsBuf) >= hsHdrLen {
			bodyLen := uint32(c.hsBuf[1])<<16 | uint32(c.hsBuf[2])<<8 | uint32(c.hsBuf[3])
			if bodyLen > maxHandshakeMsg {
				return 0, nil, fmt.Errorf("%w: declared %d", errHSBodyTruncated, bodyLen)
			}

			total := hsHdrLen + int(bodyLen)
			if len(c.hsBuf) >= total {
				msgType := Type(c.hsBuf[0])
				body := append([]byte(nil), c.hsBuf[hsHdrLen:total]...)

				c.hsBuf = consumeBuffered(c.hsBuf, total)

				return msgType, body, nil
			}
		}

		// Otherwise read another record and append/handle it.
		ct, payload, err := c.layer.ReadRecord()
		if err != nil {
			// A transport error or EOF while a partial message is buffered means
			// the message was truncated.
			if len(c.hsBuf) != 0 {
				return 0, nil, fmt.Errorf("%w: %w", errHSBodyTruncated, err)
			}

			return 0, nil, err
		}

		switch ct {
		case record.ContentTypeHandshake:
			c.hsBuf = append(c.hsBuf, payload...)
		case record.ContentTypeAlert:
			if len(c.hsBuf) != 0 {
				return 0, nil, errInterleavedHandshake
			}

			return 0, nil, decodeRemoteAlert(payload)
		default:
			if len(c.hsBuf) != 0 {
				return 0, nil, errInterleavedHandshake
			}

			return 0, nil, fmt.Errorf("%w %d during handshake", errUnexpectedRecordType, ct)
		}
	}
}

// consumeBuffered drops the first n bytes of buf and returns the compacted
// remainder as a fresh slice, so the consumed prefix is not retained and a
// returned message body cannot alias subsequent appends. Returns nil when the
// buffer is fully consumed.
func consumeBuffered(buf []byte, n int) []byte {
	if len(buf) == n {
		return nil
	}

	return append([]byte(nil), buf[n:]...)
}

// envelopeBodyFits is a compile-time proof that a handshake body can never
// overflow the envelope's uint24 length field. Every body reaching
// buildEnvelope comes from readHandshakeRecord, which caps a reassembled
// message at maxHandshakeMsg. If that cap is ever raised past what uint24 can
// express, this constant goes negative and the package stops compiling —
// rather than silently truncating a length onto the wire.
const envelopeBodyFits = uint(maxUint24 - maxHandshakeMsg)

// buildEnvelope wraps a body with the 4-byte handshake envelope.
//
// The uint24 length cannot truncate: see envelopeBodyFits.
func buildEnvelope(msgType Type, body []byte) []byte {
	_ = envelopeBodyFits

	env := make([]byte, hsEnvelopeSize+len(body))

	env[0] = byte(msgType)
	//nolint:gosec,mnd // uint24 length: bounded by maxHandshakeMsg, proven by envelopeBodyFits.
	env[1] = byte(len(body) >> 16)
	//nolint:gosec,mnd // uint24 length: bounded by maxHandshakeMsg, proven by envelopeBodyFits.
	env[2] = byte(len(body) >> 8)
	//nolint:gosec // uint24 length: bounded by maxHandshakeMsg, proven by envelopeBodyFits.
	env[3] = byte(len(body))
	copy(env[hsEnvelopeSize:], body)

	return env
}

// expandKeysManual performs key expansion with an explicit ivLen override.
// This allows CBC suites to use ivLen=0 while keeping the suite's MAC/enc lengths.
func expandKeysManual(
	suite *suites.Suite, masterSecret, clientRandom, serverRandom []byte, ivLen int,
) (*suites.KeyMaterial, error) {
	// seed is server_random || client_random per RFC 5246 §6.3.
	// tlsRandomLen is 32 (defined in messages.go).
	const sides = 2 // client side + server side.

	seed := make([]byte, sides*tlsRandomLen)
	copy(seed[:tlsRandomLen], serverRandom)
	copy(seed[tlsRandomLen:], clientRandom)

	macKeyLen := suite.MAC.KeyLen
	encKeyLen := suite.Cipher.KeyLen
	totalLen := sides*macKeyLen + sides*encKeyLen + sides*ivLen

	if totalLen == 0 {
		return nil, errKeyExpansionZeroLocal
	}

	keyBlock, err := suites.PRF(suite.PRF.Hash, masterSecret, []byte("key expansion"), seed, totalLen)
	if err != nil {
		return nil, err
	}

	km := &suites.KeyMaterial{}
	off := 0

	if macKeyLen > 0 {
		km.ClientMACKey = keyBlock[off : off+macKeyLen]

		off += macKeyLen

		km.ServerMACKey = keyBlock[off : off+macKeyLen]

		off += macKeyLen
	}

	km.ClientEncKey = keyBlock[off : off+encKeyLen]

	off += encKeyLen

	km.ServerEncKey = keyBlock[off : off+encKeyLen]

	off += encKeyLen

	if ivLen > 0 {
		km.ClientIV = keyBlock[off : off+ivLen]

		off += ivLen

		km.ServerIV = keyBlock[off : off+ivLen]
	}

	return km, nil
}
