//nolint:testpackage // white-box: drives selectClientSigAlg, sendClientCertificate and sendCertificateVerify.
package handshake

// Tests for client authentication with a GOST R 34.10-2012 key: algorithm
// selection, the CertificateVerify wire format and the explicit failure when
// the server offers no GOST algorithm.
//
// The fixtures in testdata/gostclient at the module root were generated with
// OpenSSL 3.0.22 and gost-engine v3.0.3; openssl_cv_*.txt hold a handshake
// transcript and the CertificateVerify that `openssl s_client` sent after it.

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	gost "github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls/internal/testutil"
)

// gostClientFixtureDir holds the GOST client certificates and keys shared with
// the root package's interop test.
var gostClientFixtureDir = filepath.Join("..", "..", "testdata", "gostclient")

// gostClientFixtures are the client keys under gostClientFixtureDir with the
// algorithm each one signs CertificateVerify with.
var gostClientFixtures = []struct {
	name string
	bits int
	alg  SigAndHash
}{
	{"client256a", 256, sigAlgGOST256},   // id-GostR3410-2001-CryptoPro-A-ParamSet.
	{"client256b", 256, sigAlgGOST256},   // id-GostR3410-2001-CryptoPro-B-ParamSet.
	{"client256tca", 256, sigAlgGOST256}, // id-tc26-gost-3410-12-256-paramSetA.
	{"client512a", 512, sigAlgGOST512},   // id-tc26-gost-3410-12-512-paramSetA.
	{"client512c", 512, sigAlgGOST512},   // id-tc26-gost-3410-12-512-paramSetC.
}

// loadGOSTClientKey loads a fixture key.
func loadGOSTClientKey(t *testing.T, name string) *x509gost.PrivateKey {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(gostClientFixtureDir, name+".key")) //nolint:gosec // A fixture path.
	testutil.NoErr(t, err, "read "+name+".key")

	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s.key: no PEM block", name)
	}

	key, err := x509gost.ParsePKCS8PrivateKey(block.Bytes)
	testutil.NoErr(t, err, "ParsePKCS8PrivateKey "+name)

	return key
}

// loadGOSTClientCert loads a fixture certificate.
func loadGOSTClientCert(t *testing.T, name string) *x509gost.Certificate {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(gostClientFixtureDir, name+".crt")) //nolint:gosec // A fixture path.
	testutil.NoErr(t, err, "read "+name+".crt")

	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s.crt: no PEM block", name)
	}

	cert, err := x509gost.ParseCertificate(block.Bytes)
	testutil.NoErr(t, err, "parse "+name+".crt")

	return cert
}

// verifyGOSTCertificateVerify checks a CertificateVerify signature the way
// OpenSSL's tls_process_cert_verify does: Streebog of the transcript, read as
// a little-endian number, and the wire signature reversed into s || r.
func verifyGOSTCertificateVerify(
	t *testing.T, cert *x509gost.Certificate, transcript []byte, alg SigAndHash, wireSig []byte,
) {
	t.Helper()

	var h hash.Hash

	switch alg {
	case sigAlgGOST256, sigAlgGOST256Legacy:
		h = gost.NewStreebog256Hash()
	case sigAlgGOST512, sigAlgGOST512Legacy:
		h = gost.NewStreebog512Hash()
	default:
		t.Fatalf("not a GOST algorithm: 0x%02x%02x", alg.Hash, alg.Sig)
	}

	h.Write(transcript)

	alpha := h.Sum(nil)
	slices.Reverse(alpha)

	sig := slices.Clone(wireSig)
	slices.Reverse(sig)

	curve, err := gost.CurveByOID(cert.CurveOID)
	testutil.NoErr(t, err, "CurveByOID")

	ok, err := gost.VerifyDigestOnCurve(curve, cert.PubKeyRaw, alpha, sig)
	testutil.NoErr(t, err, "VerifyDigestOnCurve")
	testutil.Ok(t, ok, "CertificateVerify signature verifies")
}

// readOpenSSLVector reads a transcript and the CertificateVerify message that
// followed it.
func readOpenSSLVector(t *testing.T, name string) (transcript []byte, cv *CertificateVerify) {
	t.Helper()

	f, err := os.Open(filepath.Join(gostClientFixtureDir, name)) //nolint:gosec // A fixture path.
	testutil.NoErr(t, err, "open "+name)

	defer func() { _ = f.Close() }()

	fields := map[string][]byte{}

	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)

	for sc.Scan() {
		key, value, found := strings.Cut(sc.Text(), ": ")
		testutil.Ok(t, found, name+": line is \"key: hex\"")

		b, err := hex.DecodeString(value)
		testutil.NoErr(t, err, name+": "+key)

		fields[key] = b
	}

	testutil.NoErr(t, sc.Err(), "scan "+name)

	msg, _, err := ParseMessage(fields["certificate_verify"])
	testutil.NoErr(t, err, name+": parse CertificateVerify")

	cv, ok := msg.(*CertificateVerify)
	testutil.Ok(t, ok, fmt.Sprintf("%s: got %T, want *CertificateVerify", name, msg))

	return fields["transcript"], cv
}

// readWrittenCertificateVerify parses the single plaintext record the layer
// wrote as a CertificateVerify message.
func readWrittenCertificateVerify(t *testing.T, written []byte) *CertificateVerify {
	t.Helper()

	testutil.MinLen(t, written, 5, "record header")

	payload := written[5:]
	testutil.Len(t, payload, int(written[3])<<8|int(written[4]), "record payload")

	msg, _, err := ParseMessage(payload)
	testutil.NoErr(t, err, "parse CertificateVerify")

	cv, ok := msg.(*CertificateVerify)
	testutil.Ok(t, ok, fmt.Sprintf("got %T, want *CertificateVerify", msg))

	return cv
}

// TestGOSTCertificateVerify_OpenSSLVector pins the wire format to what OpenSSL
// with gost-engine produces: the code point it picks for each key size and a
// signature that verifies under the rules sendCertificateVerify signs by.
func TestGOSTCertificateVerify_OpenSSLVector(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		vector, cert string
		alg          SigAndHash
	}{
		{"openssl_cv_256a.txt", "client256a", sigAlgGOST256},
		{"openssl_cv_512a.txt", "client512a", sigAlgGOST512},
	} {
		t.Run(tc.cert, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			transcript, cv := readOpenSSLVector(t, tc.vector)
			cert := loadGOSTClientCert(t, tc.cert)

			// Act and assert.
			testutil.Equal(t, cv.Algorithm, tc.alg, "algorithm OpenSSL chose")
			verifyGOSTCertificateVerify(t, cert, transcript, cv.Algorithm, cv.Signature)
		})
	}
}

// TestSendCertificateVerify_GOST signs with every fixture key and checks the
// result under OpenSSL's rules, for both the RFC 9189 and the legacy code
// points.
func TestSendCertificateVerify_GOST(t *testing.T) {
	t.Parallel()

	for _, fx := range gostClientFixtures {
		legacy := sigAlgGOST256Legacy
		if fx.bits == gostKeyBits512 {
			legacy = sigAlgGOST512Legacy
		}

		for _, alg := range []SigAndHash{fx.alg, legacy} {
			t.Run(fmt.Sprintf("%s/0x%02x%02x", fx.name, alg.Hash, alg.Sig), func(t *testing.T) {
				t.Parallel()

				// Arrange.
				key := loadGOSTClientKey(t, fx.name)
				cert := loadGOSTClientCert(t, fx.name)
				transcript := []byte("client hello ... client key exchange")
				layer, w := makeRecordLayerWithCapture()
				tr := NewTranscript()
				tr.Write(transcript)

				c := &ClientState{
					params:     ClientParams{Rand: rand.Reader, Certificates: []ClientCertificate{{PrivateKey: key}}},
					layer:      layer,
					transcript: tr,
				}

				// Act.
				err := c.sendCertificateVerify(alg)

				// Assert.
				testutil.NoErr(t, err, "sendCertificateVerify")

				cv := readWrittenCertificateVerify(t, w.Bytes())
				testutil.Equal(t, cv.Algorithm, alg, "algorithm")
				testutil.Len(t, cv.Signature, fx.bits/4, "signature")
				verifyGOSTCertificateVerify(t, cert, transcript, alg, cv.Signature)
			})
		}
	}
}

// TestSelectClientSigAlg_GOST checks that a GOST key matches only algorithms of
// its own size and prefers the RFC 9189 code points.
func TestSelectClientSigAlg_GOST(t *testing.T) {
	t.Parallel()

	key256 := loadGOSTClientKey(t, "client256a")
	key512 := loadGOSTClientKey(t, "client512a")
	rsaKey, _, _ := newTestRSACert(t)
	rsaSHA256 := SigAndHash{Hash: sigHashByte, Sig: sigAlgRSA}

	for _, tc := range []struct {
		name   string
		key    any
		server []SigAndHash
		want   SigAndHash
		wantOK bool
	}{
		{"256/OpenSSLDefault", key256, []SigAndHash{
			rsaSHA256, sigAlgGOST256, sigAlgGOST512, sigAlgGOST256Legacy, sigAlgGOST512Legacy,
		}, sigAlgGOST256, true},
		{"512/OpenSSLDefault", key512, []SigAndHash{
			rsaSHA256, sigAlgGOST256, sigAlgGOST512, sigAlgGOST256Legacy, sigAlgGOST512Legacy,
		}, sigAlgGOST512, true},
		{"256/PrefersIntrinsic", key256, []SigAndHash{sigAlgGOST256Legacy, sigAlgGOST256}, sigAlgGOST256, true},
		{"256/LegacyOnly", key256, []SigAndHash{sigAlgGOST256Legacy}, sigAlgGOST256Legacy, true},
		{"512/LegacyOnly", key512, []SigAndHash{sigAlgGOST512Legacy}, sigAlgGOST512Legacy, true},
		{"256/Only512Offered", key256, []SigAndHash{sigAlgGOST512, sigAlgGOST512Legacy}, SigAndHash{}, false},
		{"512/Only256Offered", key512, []SigAndHash{sigAlgGOST256, sigAlgGOST256Legacy}, SigAndHash{}, false},
		{"256/NoGOSTOffered", key256, []SigAndHash{rsaSHA256}, SigAndHash{}, false},
		{"RSA/OnlyGOSTOffered", rsaKey, []SigAndHash{sigAlgGOST256, sigAlgGOST512}, SigAndHash{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Arrange.
			c := newMinimalClientState([]ClientCertificate{{PrivateKey: tc.key}}, tc.server)

			// Act.
			got, ok := c.selectClientSigAlg()

			// Assert.
			testutil.Equal(t, ok, tc.wantOK, "selectClientSigAlg ok")
			testutil.Equal(t, got, tc.want, "selectClientSigAlg algorithm")
		})
	}
}

// TestClientHello_OmitsGOSTSigAlgs checks that the GOST algorithms serve client
// authentication only: they are neither offered in the ClientHello nor
// accepted on a ServerKeyExchange.
func TestClientHello_OmitsGOSTSigAlgs(t *testing.T) {
	t.Parallel()

	for _, alg := range gostClientAuthAlgs {
		// Act.
		advertised := sigAlgAdvertised(alg.Hash, alg.Sig)

		// Assert.
		testutil.NotOk(t, advertised, fmt.Sprintf("0x%02x%02x advertised", alg.Hash, alg.Sig))
		testutil.Ok(t, slices.Contains(clientAuthSigAlgs, alg),
			fmt.Sprintf("0x%02x%02x in clientAuthSigAlgs", alg.Hash, alg.Sig))
	}
}

// TestSendCertificateVerify_GOSTKeySizeMismatch checks that a GOST key is
// never asked to sign under an algorithm of the other size.
func TestSendCertificateVerify_GOSTKeySizeMismatch(t *testing.T) {
	t.Parallel()

	// Arrange.
	layer, _ := makeRecordLayerWithCapture()
	c := &ClientState{
		params: ClientParams{
			Rand:         rand.Reader,
			Certificates: []ClientCertificate{{PrivateKey: loadGOSTClientKey(t, "client256a")}},
		},
		layer:      layer,
		transcript: NewTranscript(),
	}

	// Act.
	err := c.sendCertificateVerify(sigAlgGOST512)

	// Assert.
	testutil.ErrIs(t, err, errGOSTSigAlgKeyMismatch, "sendCertificateVerify")
}

type shortSigner struct{ crypto.Signer }

func (shortSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte{1}, nil
}

func TestSendCertificateVerify_GOSTShortSignature(t *testing.T) {
	t.Parallel()

	key := shortSigner{loadGOSTClientKey(t, "client256a")}
	c := newMinimalClientState([]ClientCertificate{{PrivateKey: key}}, gostClientAuthAlgs)

	c.layer, _ = makeRecordLayerWithCapture()
	c.transcript = NewTranscript()

	err := c.sendCertificateVerify(sigAlgGOST256)
	testutil.ErrIs(t, err, errGOSTSignatureLength, "sendCertificateVerify")
}

// errReader fails every read.
type errReader struct{}

var errRandFailed = errors.New("rand failed")

func (errReader) Read([]byte) (int, error) { return 0, errRandFailed }

// TestSendCertificateVerify_GOSTSignFails checks that a failure to sign aborts
// the handshake with the cause.
func TestSendCertificateVerify_GOSTSignFails(t *testing.T) {
	t.Parallel()

	// Arrange.
	layer, _ := makeRecordLayerWithCapture()
	c := &ClientState{
		params: ClientParams{
			Rand:         errReader{},
			Certificates: []ClientCertificate{{PrivateKey: loadGOSTClientKey(t, "client256a")}},
		},
		layer:      layer,
		transcript: NewTranscript(),
	}

	// Act.
	err := c.sendCertificateVerify(sigAlgGOST256)

	// Assert.
	testutil.ErrIs(t, err, errRandFailed, "sendCertificateVerify")
}

// TestSelectClientSigAlg_GOST2001Key checks that a GOST R 34.10-2001 key
// matches no algorithm, the 2012 ones included.
func TestSelectClientSigAlg_GOST2001Key(t *testing.T) {
	t.Parallel()

	// Arrange.
	key, err := x509gost.NewPrivateKey(x509gost.AlgoR341001, asn1.ObjectIdentifier{1, 2, 643, 2, 2, 35, 1},
		bytes.Repeat([]byte{0x01}, 32))
	testutil.NoErr(t, err, "NewPrivateKey")

	c := newMinimalClientState([]ClientCertificate{{PrivateKey: key}}, gostClientAuthAlgs)

	// Act.
	_, ok := c.selectClientSigAlg()

	// Assert.
	testutil.NotOk(t, ok, "selectClientSigAlg")
}
