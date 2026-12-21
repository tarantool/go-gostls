package gostls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"time"

	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls/internal/handshake"
)

// ErrClientCertNotRequested is returned when [Config.RequireClientCertificate]
// is set and the server does not request a client certificate. Use [errors.Is]
// to distinguish this from a missing client key or an incompatible request.
var ErrClientCertNotRequested = handshake.ErrClientCertNotRequested

// Sentinel errors for static err113 compliance.
var (
	// errRootCAsMutuallyExclusive is returned when both RootCAs and RootCAPEMs are set.
	errRootCAsMutuallyExclusive = errors.New(
		"tls: Config.RootCAs and Config.RootCAPEMs are mutually exclusive; set only one",
	)
	// errRootCAPEMParseFailed is wrapped with the index to indicate a parse failure.
	errRootCAPEMParseFailed = errors.New("tls: RootCAPEMs: failed to parse certificate")
	// errRootCAPEMNoCerts is wrapped with the index to indicate no CERTIFICATE blocks.
	errRootCAPEMNoCerts = errors.New("tls: RootCAPEMs: no CERTIFICATE blocks found")
	// errCertUnsupportedKeyType is wrapped with cert index and key type.
	errCertUnsupportedKeyType = errors.New(
		"tls: Certificates: PrivateKey has unsupported type; " +
			"want *rsa.PrivateKey, *ecdsa.PrivateKey or a GOST crypto.Signer",
	)
	// errCertUnsupportedCurve is wrapped with the cert index and the curve: no
	// TLS 1.2 signature algorithm here signs with an ECDSA key on any other
	// curve.
	errCertUnsupportedCurve = errors.New(
		"tls: Certificates: ECDSA PrivateKey has unsupported curve; want P-256, P-384 or P-521",
	)
	// errCertGOST2001Key is wrapped with the cert index: TLS 1.2 client
	// authentication here signs with GOST R 34.10-2012 keys only.
	errCertGOST2001Key = errors.New(
		"tls: Certificates: GOST R 34.10-2001 private keys are not supported; use a GOST R 34.10-2012 key",
	)
	// errCertGOSTLeafNotGOST is wrapped with the cert index when a GOST
	// private key comes with a leaf that carries no GOST public key.
	errCertGOSTLeafNotGOST = errors.New("tls: Certificates: leaf certificate does not carry a GOST public key")
	// errCertGOSTKeyMismatch is wrapped with the cert index when a GOST private
	// key does not belong to the leaf certificate.
	errCertGOSTKeyMismatch = errors.New(
		"tls: Certificates: GOST private key does not match the leaf certificate's public key",
	)
	errClientCertificateRequired = errors.New("tls: Config.RequireClientCertificate requires a client certificate")
	// errCertEmptyChain is wrapped with the cert index.
	errCertEmptyChain = errors.New("tls: Certificates: Certificate chain is empty")
	// errCertEmptyChainEntry is wrapped with the cert index and the chain index.
	errCertEmptyChainEntry = errors.New("tls: Certificates: Certificate chain entry is empty")
	// errVersionRangeExcludesTLS12 is wrapped with the configured bounds when
	// Config.MinVersion/MaxVersion rule out the one version this module speaks.
	errVersionRangeExcludesTLS12 = errors.New("tls: gostls supports TLS 1.2 only")
)

// TLS protocol version numbers, spelled and valued as in crypto/tls.
//
// This module implements TLS 1.2 and nothing else, so VersionTLS12 is the only
// version Config.MinVersion/MaxVersion can actually select. The neighbouring
// constants exist for source compatibility: code carrying the usual
// `MinVersion: tls.VersionTLS12` hygiene line — or any other bound — keeps
// compiling after the package is swapped, and a bound that excludes TLS 1.2 is
// reported at handshake time instead of being silently ignored.
const (
	VersionTLS10 = 0x0301
	VersionTLS11 = 0x0302
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304
)

// Certificate holds a certificate chain and its private key.
// The field layout matches crypto/tls.Certificate, so a value built for
// crypto/tls can be assigned field by field without reshaping.
// X509KeyPair and LoadX509KeyPair build one from PEM-encoded files.
type Certificate struct {
	// Certificate holds the DER-encoded certificate chain: the leaf first,
	// followed by any intermediates needed to let the peer build a path to a
	// CA it trusts. The chain is sent verbatim in the client Certificate
	// message. At least one entry is required, and no entry may be empty.
	Certificate [][]byte

	// PrivateKey is the private key corresponding to the leaf certificate's
	// public key. Required when using mutual TLS (client authentication).
	//
	// It must be a *rsa.PrivateKey, a *ecdsa.PrivateKey on P-256, P-384 or
	// P-521, or a crypto.Signer whose Public method returns a *x509gost.PublicKey
	// for GOST R 34.10-2012 (256 or 512 bits) matching the leaf certificate.
	// A *x509gost.PrivateKey implements this contract. Sign receives the
	// Streebog digest in hash.Hash.Sum order and crypto.Hash(0) as opts.
	// It must return s || r, each half big-endian, as in a GOST X.509 signature.
	// External signers are supported only for GOST. Public and Sign run
	// synchronously: dial deadlines cannot interrupt them. Set timeouts on
	// external key store operations. A signer shared by a Config and its
	// clones must support concurrent calls from parallel handshakes.
	PrivateKey crypto.PrivateKey

	// Leaf is the parsed leaf certificate, i.e. Certificate[0]. It is optional,
	// is never consulted by this package, and never substitutes for the DER in
	// Certificate — which is what actually goes on the wire, and which is
	// validated at handshake start whether Leaf is set or not.
	Leaf *x509.Certificate
}

// Config is the TLS 1.2 client configuration. Field names and semantics
// mirror crypto/tls.Config where the feature exists in stdlib.
//
// Only a subset of crypto/tls.Config is implemented.
type Config struct {
	// RootCAs defines the set of root certificate authorities used to verify
	// the server's certificate. If nil, the host's default root CA set is used.
	//
	// RootCAs and RootCAPEMs are mutually exclusive. Setting both is an error.
	RootCAs *x509.CertPool

	// RootCAPEMs holds PEM-encoded trusted root certificates. Each element may
	// be a single PEM block or a concatenation of multiple PEM blocks. Only
	// CERTIFICATE-typed blocks are used; other block types (keys, etc.) are
	// ignored, but each element must contain at least one CERTIFICATE block.
	//
	// This field is the preferred way to supply an in-memory trust store when
	// using the openssl backend, where RootCAs is not supported.
	//
	// RootCAs and RootCAPEMs are mutually exclusive. Setting both is an error.
	RootCAPEMs [][]byte

	// GOSTRoots is the trust store for GOST-signed server certificates. The
	// stdlib pools (RootCAs/RootCAPEMs) cannot verify GOST signatures, so a
	// GOST trust anchor must be supplied here as a parsed x509gost certificate.
	// If the server presents a GOST-signed certificate and GOSTRoots is empty,
	// verification fails (unless InsecureSkipVerify). It is not consulted for
	// non-GOST certificates.
	GOSTRoots []*x509gost.Certificate

	// GOSTIntermediates optionally bridges a GOST-signed leaf to a root in
	// GOSTRoots through intermediate CA certificates. Leave nil for a direct
	// leaf-signed-by-root chain.
	GOSTIntermediates []*x509gost.Certificate

	// Certificates contains client certificates for mutual TLS (mTLS) client
	// authentication. When the server sends a CertificateRequest during the
	// handshake, the first entry in this slice is offered, chain included.
	// Later entries are ignored, even if the first entry is unusable.
	//
	// Its PrivateKey must meet the requirements of Certificate.PrivateKey.
	// An unsupported key type or curve, including a GOST R 34.10-2001 key, causes Handshake()
	// to return a hard error. So does an empty Certificate chain or an empty
	// entry within it, and a GOST key that does not match its leaf
	// certificate.
	//
	// CertificateVerify uses the first locally preferred algorithm that the
	// server offers for the key:
	//   - RSA: rsa_pkcs1_sha256 or rsa_pkcs1_sha384;
	//   - ECDSA: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384 or
	//     ecdsa_secp521r1_sha512, the one that matches the key's curve;
	//   - GOST: gostr34102012_256 or gostr34102012_512 (RFC 9189), whichever
	//     matches the key's size, or OpenSSL's older code point for it when
	//     the server offers only that.
	//
	// If the server offers none of them, the handshake fails with an error
	// that names the key type and the algorithms the server offered. Unlike
	// crypto/tls, which then sends an empty Certificate message and continues
	// without client authentication, a configured client certificate is
	// never silently dropped: against a server that only requests a
	// certificate, that would complete an anonymous handshake.
	Certificates []Certificate

	// RequireClientCertificate makes the handshake fail if the client cannot
	// present a certificate. Certificates must be non-empty. If the server
	// omits the request, the handshake fails with [ErrClientCertNotRequested].
	// The default allows the server to omit the request. Presentation does
	// not guarantee that the server verified the chain.
	RequireClientCertificate bool

	// ServerName identifies the server for certificate verification. Dial and
	// Dialer use the host from the address if ServerName is empty. DNS names
	// are sent in SNI without a trailing dot; IP addresses are not.
	ServerName string

	// CipherSuites specifies the list of cipher suite IDs to offer in the
	// ClientHello. If nil, all registered suites whose cipher is AES-128-CBC,
	// AES-256-CBC, AES-128-GCM, AES-256-GCM, or CHACHA20-POLY1305 are offered.
	CipherSuites []uint16

	// InsecureSkipVerify controls whether the client verifies the server's
	// certificate chain and host name.
	//
	// WARNING: Setting this to true disables all certificate authentication.
	// The connection is susceptible to man-in-the-middle attacks. Use only
	// for debugging or with VerifyPeerCertificate performing custom verification.
	InsecureSkipVerify bool

	// VerifyPeerCertificate is called after normal certificate verification
	// (or instead of it if InsecureSkipVerify is true). The first argument is
	// the raw DER bytes of the certificates provided by the server. The second
	// is the verified chains (empty when InsecureSkipVerify is true).
	//
	// A non-nil error aborts the handshake with bad_certificate.
	VerifyPeerCertificate func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error

	// Rand provides the source of entropy for random values used during the
	// handshake: client random, client ephemeral keys, RSA pre-master secret,
	// and CBC per-record IVs.
	//
	// If nil, crypto/rand.Reader is used (the correct default for production).
	// Override in tests to produce deterministic handshake bytes.
	Rand io.Reader

	// KeyLogWriter receives the TLS 1.2 master secret in NSS key log format
	// (CLIENT_RANDOM) as soon as it is derived. A nil writer disables logging.
	// Writes are serialized across connections, including those using cloned
	// or independent Configs. A write error aborts the handshake.
	//
	// WARNING: Anyone with the key log can decrypt captured TLS traffic.
	// Use only for debugging. Never enable this in production.
	KeyLogWriter io.Writer

	// Time returns the current time for server certificate verification.
	// If nil, time.Now is used. It does not affect connection deadlines.
	Time func() time.Time

	// MinVersion is the lowest TLS version the caller is willing to accept.
	// Zero means "unset", which is the only value with no effect on behaviour:
	// the handshake always negotiates TLS 1.2 regardless.
	//
	// The field exists so that configurations written against crypto/tls port
	// over unchanged. A non-zero bound is honoured to the extent it can be —
	// one that excludes TLS 1.2 fails the handshake rather than being ignored.
	MinVersion uint16

	// MaxVersion is the highest TLS version the caller is willing to accept.
	// Zero means "unset". See MinVersion for why the field exists and what a
	// non-zero value does.
	MaxVersion uint16
}

// Clone returns a copy of c that shares no slice with the original: the slice
// fields are copied element by element, down to the DER chains inside
// Certificates, so appending to or overwriting a clone's slices cannot be
// observed through c.
//
// Pointers, interfaces and functions are shared, not duplicated — RootCAs,
// the x509gost certificates in GOSTRoots/GOSTIntermediates, each Certificate's
// PrivateKey and Leaf, Rand, Time, KeyLogWriter and VerifyPeerCertificate. They are
// configuration handed in by the caller and treated as immutable once set,
// which is exactly how crypto/tls.Config.Clone treats its own.
//
// A nil receiver clones to nil, so an unset *Config can be passed through
// Clone without a guard at the call site.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}

	// Spelled out field by field rather than as `clone := *c`. A struct copy
	// would pick up a newly added field silently — and share its slice with the
	// original — whereas an exhaustive literal leaves the field zero, which is
	// what the field sweep in config_clone_test.go detects.
	return &Config{
		RootCAs:                  c.RootCAs,
		RootCAPEMs:               cloneByteSlices(c.RootCAPEMs),
		GOSTRoots:                slices.Clone(c.GOSTRoots),
		GOSTIntermediates:        slices.Clone(c.GOSTIntermediates),
		Certificates:             cloneCertificates(c.Certificates),
		RequireClientCertificate: c.RequireClientCertificate,
		ServerName:               c.ServerName,
		CipherSuites:             slices.Clone(c.CipherSuites),
		InsecureSkipVerify:       c.InsecureSkipVerify,
		VerifyPeerCertificate:    c.VerifyPeerCertificate,
		Rand:                     c.Rand,
		KeyLogWriter:             c.KeyLogWriter,
		Time:                     c.Time,
		MinVersion:               c.MinVersion,
		MaxVersion:               c.MaxVersion,
	}
}

// cloneByteSlices copies both levels of a [][]byte. slices.Clone would copy
// only the outer one, leaving the byte slices themselves shared.
func cloneByteSlices(s [][]byte) [][]byte {
	if s == nil {
		return nil
	}

	out := make([][]byte, len(s))
	for i, b := range s {
		out[i] = bytes.Clone(b)
	}

	return out
}

// cloneCertificates copies a Certificate slice, including each entry's DER
// chain. The private key and the parsed leaf are shared, as documented on Clone.
func cloneCertificates(certs []Certificate) []Certificate {
	if certs == nil {
		return nil
	}

	out := make([]Certificate, len(certs))
	for i, cert := range certs {
		out[i] = cert
		out[i].Certificate = cloneByteSlices(cert.Certificate)
	}

	return out
}

// checkVersions reports whether the configured MinVersion/MaxVersion range can
// still contain TLS 1.2, the only version this module negotiates. Silently
// ignoring a range that rules it out would turn a deliberate policy — "TLS 1.3
// or nothing" — into a downgrade the caller never agreed to, so the handshake
// fails instead.
//
// A zero bound is "unset" and constrains nothing.
func (c *Config) checkVersions() error {
	if c == nil {
		return nil
	}

	if c.MinVersion != 0 && c.MinVersion > VersionTLS12 {
		return fmt.Errorf(
			"tls: Config.MinVersion is 0x%04x, above TLS 1.2 (0x%04x): %w",
			c.MinVersion, VersionTLS12, errVersionRangeExcludesTLS12,
		)
	}

	if c.MaxVersion != 0 && c.MaxVersion < VersionTLS12 {
		return fmt.Errorf(
			"tls: Config.MaxVersion is 0x%04x, below TLS 1.2 (0x%04x): %w",
			c.MaxVersion, VersionTLS12, errVersionRangeExcludesTLS12,
		)
	}

	if c.MinVersion != 0 && c.MaxVersion != 0 && c.MinVersion > c.MaxVersion {
		return fmt.Errorf(
			"tls: Config.MinVersion 0x%04x is above Config.MaxVersion 0x%04x: %w",
			c.MinVersion, c.MaxVersion, errVersionRangeExcludesTLS12,
		)
	}

	return nil
}

// rand returns the configured random source, defaulting to crypto/rand.Reader.
func (c *Config) rand() io.Reader {
	if c != nil && c.Rand != nil {
		return c.Rand
	}

	return rand.Reader
}

// gostCertsParam boxes a GOST certificate slice for the any-typed
// ClientParams.GOSTRoots/GOSTIntermediates fields, mapping a nil slice to a
// genuine nil interface (rather than a non-nil interface wrapping a nil slice)
// so the handshake's GOST trust checks behave as documented.
func gostCertsParam(certs []*x509gost.Certificate) any {
	if certs == nil {
		return nil
	}

	return certs
}

// rootCAPool returns the certificate pool to use for server verification.
//
// Priority rules:
//   - If both RootCAs and RootCAPEMs are set, an error is returned.
//   - If only RootCAs is set, it is returned as-is.
//   - If only RootCAPEMs is set, a new pool is built from those PEM blocks.
//   - If neither is set, nil is returned (the backend uses the OS trust store).
//
// When c is nil, (nil, nil) is returned.
func (c *Config) rootCAPool() (*x509.CertPool, error) {
	if c == nil {
		return nil, nil //nolint:nilnil // nil pool means "use OS trust store", which is the intended zero value
	}

	if c.RootCAs != nil && len(c.RootCAPEMs) > 0 {
		return nil, errRootCAsMutuallyExclusive
	}

	if c.RootCAs != nil {
		return c.RootCAs, nil
	}

	if len(c.RootCAPEMs) == 0 {
		return nil, nil //nolint:nilnil // nil pool means "use OS trust store", which is the intended zero value
	}

	pool := x509.NewCertPool()
	for i, block := range c.RootCAPEMs {
		if !pool.AppendCertsFromPEM(block) {
			// AppendCertsFromPEM returns false when no CERTIFICATE blocks were
			// found. Other block types are silently ignored by AppendCertsFromPEM,
			// but an element with no certificates at all is a misconfiguration.
			//
			// We need to distinguish "no blocks at all" from "blocks present but
			// no CERTIFICATE type". Decode to check.
			hasCertBlock := false
			rest := block

			for {
				var pemBlock *pem.Block

				pemBlock, rest = pem.Decode(rest)

				if pemBlock == nil {
					break
				}

				if pemBlock.Type == pemTypeCertificate {
					hasCertBlock = true
					break
				}
			}

			if hasCertBlock {
				// There was a CERTIFICATE block but it failed to parse.
				return nil, fmt.Errorf("tls: RootCAPEMs[%d]: %w", i, errRootCAPEMParseFailed)
			}

			return nil, fmt.Errorf("tls: RootCAPEMs[%d]: %w", i, errRootCAPEMNoCerts)
		}
	}

	return pool, nil
}

// validatedGOSTSigner keeps algorithm selection and signing tied to the
// public key checked against the leaf, without further key store lookups.
type validatedGOSTSigner struct {
	crypto.Signer

	pub *x509gost.PublicKey
}

func (s validatedGOSTSigner) Public() crypto.PublicKey { return s.pub }

// clientCerts validates and converts the only entry the handshake offers.
//
// Validation rules (hard errors — fail loud at handshake start):
//   - PrivateKey must be *rsa.PrivateKey, *ecdsa.PrivateKey or a GOST
//     R 34.10-2012 crypto.Signer.
//   - An ECDSA key must be on P-256, P-384 or P-521, the curves a TLS 1.2
//     signature algorithm here exists for: a key on any other curve could
//     never sign a CertificateVerify.
//   - A GOST key must match the public key of the leaf, Certificate[0]: a
//     mismatch would otherwise surface only as the server's decrypt_error.
//   - Certificate must hold at least one entry, and every entry must be
//     non-empty. The chain is what gets placed on the wire; a pre-populated
//     Leaf is auxiliary metadata and does not substitute for the DER bytes.
//   - Certificate[0] must parse, which rejects a chain whose leaf is not a
//     certificate at all. This runs whether or not Leaf is set: Leaf says what
//     the caller believes the leaf to be, the chain is what the peer will
//     actually receive, and only the second one can be wrong on the wire.
//
// Returns (nil, nil) when Certificates is empty and presentation is optional.
func (c *Config) clientCerts() ([]handshake.ClientCertificate, error) {
	if len(c.Certificates) == 0 {
		if c.RequireClientCertificate {
			return nil, errClientCertificateRequired
		}

		return nil, nil
	}

	cert := c.Certificates[0]

	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || nilSigner(signer) {
		return nil, unsupportedClientKey(cert.PrivateKey)
	}

	var gostPub *x509gost.PublicKey

	switch key := signer.(type) {
	case *rsa.PrivateKey:
		// OK.
	case *ecdsa.PrivateKey:
		if !supportedClientCurve(key.Curve) {
			return nil, fmt.Errorf(
				"tls: Certificates[0].PrivateKey curve %s: %w", curveName(key.Curve), errCertUnsupportedCurve,
			)
		}
	case ed25519.PrivateKey, *ed25519.PrivateKey:
		// Ed25519 is unsupported and Public panics on a short key.
		return nil, unsupportedClientKey(key)
	default:
		gostPub = gostPublicKey(signer)
		if gostPub == nil {
			return nil, unsupportedClientKey(key)
		}
	}

	// The chain is what gets emitted on the wire; validate unconditionally,
	// regardless of whether Leaf is pre-parsed. An empty entry would
	// otherwise produce a malformed zero-length certificate entry (RFC 5246
	// §7.4.2 requires each entry in the list to be at least 1 byte).
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("tls: Certificates[0]: %w", errCertEmptyChain)
	}

	for j, der := range cert.Certificate {
		if len(der) == 0 {
			return nil, fmt.Errorf("tls: Certificates[0].Certificate[%d]: %w", j, errCertEmptyChainEntry)
		}
	}

	// Unconditional: gating this on Leaf being nil would let the presence of
	// an inspection-only field decide whether the bytes headed for the wire
	// are checked at all. crypto/tls populates Leaf from X509KeyPair, so a
	// ported config arrives with it set — exactly the case where a mismatched
	// or truncated chain would otherwise sail past and fail at the peer as an
	// opaque alert.
	_, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("tls: Certificates[0].Certificate[0]: %w", err)
	}

	if gostPub != nil {
		err := checkGOSTClientKey(gostPub, cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("tls: Certificates[0]: %w", err)
		}

		signer = validatedGOSTSigner{Signer: signer, pub: gostPub}
	}

	return []handshake.ClientCertificate{{
		RawChain:   cert.Certificate,
		PrivateKey: signer,
	}}, nil
}

func unsupportedClientKey(key crypto.PrivateKey) error {
	return fmt.Errorf("tls: Certificates[0].PrivateKey type %T: %w", key, errCertUnsupportedKeyType)
}

// A typed nil pointer still satisfies crypto.Signer.
func nilSigner(signer crypto.Signer) bool {
	v := reflect.ValueOf(signer)

	return v.Kind() == reflect.Pointer && v.IsNil()
}

// supportedClientCurve reports whether an ECDSA client key on curve can sign a
// CertificateVerify: ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384 and
// ecdsa_secp521r1_sha512 cover P-256, P-384 and P-521.
func supportedClientCurve(curve elliptic.Curve) bool {
	switch curve {
	case elliptic.P256(), elliptic.P384(), elliptic.P521():
		return true
	default:
		return false
	}
}

// curveName returns the name of curve for error messages.
func curveName(curve elliptic.Curve) string {
	if curve == nil || curve.Params() == nil {
		return "<nil>"
	}

	return curve.Params().Name
}

// checkGOSTClientKey checks that key is a GOST R 34.10-2012 key and belongs to
// the leaf certificate leafDER.
func checkGOSTClientKey(pub *x509gost.PublicKey, leafDER []byte) error {
	if pub.Algorithm == x509gost.AlgoR341001 {
		return errCertGOST2001Key
	}

	leaf, err := x509gost.ParseCertificate(leafDER)
	if err != nil {
		return fmt.Errorf("%w: %w", errCertGOSTLeafNotGOST, err)
	}

	leafPub := leaf.GOSTPublicKey()
	if leafPub == nil {
		return errCertGOSTLeafNotGOST
	}

	if !gostPublicKeysMatch(pub, leafPub) {
		return errCertGOSTKeyMismatch
	}

	return nil
}
