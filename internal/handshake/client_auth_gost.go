package handshake

// Client authentication with a GOST R 34.10-2012 key: the CertificateVerify
// signature algorithms and the signing rules.
//
// The wire format was pinned against OpenSSL 3.0 with gost-engine v3.0.3, in
// both directions: CertificateVerify messages produced by `openssl s_client`
// verify under the rules below (see TestGOSTCertificateVerify_OpenSSLVector),
// and `openssl s_server -Verify` accepts the ones produced here (see
// TestGOSTEngineInterop_ClientAuth). For every curve and both key sizes:
//
//   - The signed data is the handshake transcript up to, not including, the
//     CertificateVerify, hashed with Streebog-256 for a 256-bit key and with
//     Streebog-512 for a 512-bit key, whichever code point carries it.
//   - The digest enters GOST R 34.10 as a little-endian number, as it does in
//     an X.509 signature; x509gost.PrivateKey.Sign applies that rule.
//   - The signature on the wire is the X.509 encoding s || r (each half
//     big-endian) with the whole byte string reversed, i.e. LE(r) || LE(s).
//     OpenSSL applies this BUF_reverse in tls_construct_cert_verify and undoes
//     it in tls_process_cert_verify for every GOST key type.

import (
	"crypto"
	"fmt"
	"slices"
	"strings"

	gost "github.com/tarantool/go-gostcrypto"
	"github.com/tarantool/go-gostcrypto/x509gost"
)

// GOST signature algorithms for CertificateVerify.
//
// RFC 9189 assigns gostr34102012_256 (0x40) and gostr34102012_512 (0x41) with
// the "intrinsic" hash (0x08). OpenSSL also offers, and accepts, its earlier
// private code points: TLSEXT_hash_gostr34112012_256 with
// TLSEXT_signature_gostr34102012_256 (0xeeee), and the 512-bit pair (0xefef).
// Both forms sign the same bytes the same way; only the code point differs.
const (
	sigHashIntrinsic  = uint8(0x08) // RFC 9189 intrinsic: the scheme fixes the hash.
	sigAlgGOST256Byte = uint8(0x40) // RFC 9189 gostr34102012_256.
	sigAlgGOST512Byte = uint8(0x41) // RFC 9189 gostr34102012_512.
	sigGOST256Legacy  = uint8(0xee) // OpenSSL: both the hash and the signature byte.
	sigGOST512Legacy  = uint8(0xef) // OpenSSL: both the hash and the signature byte.
)

var (
	sigAlgGOST256       = SigAndHash{Hash: sigHashIntrinsic, Sig: sigAlgGOST256Byte}
	sigAlgGOST512       = SigAndHash{Hash: sigHashIntrinsic, Sig: sigAlgGOST512Byte}
	sigAlgGOST256Legacy = SigAndHash{Hash: sigGOST256Legacy, Sig: sigGOST256Legacy}
	sigAlgGOST512Legacy = SigAndHash{Hash: sigGOST512Legacy, Sig: sigGOST512Legacy}
)

// gostClientAuthAlgs lists the GOST CertificateVerify algorithms in order of
// preference. The RFC 9189 code points come first, which is also what
// OpenSSL's own client picks from a server that offers both forms.
var gostClientAuthAlgs = []SigAndHash{
	sigAlgGOST256, sigAlgGOST512, sigAlgGOST256Legacy, sigAlgGOST512Legacy,
}

const (
	gostKeyBits256 = 256
	gostKeyBits512 = 512

	// gostBitsPerSigByte relates the key size to the signature length: a
	// signature is two coordinates, 2·bits/8 = bits/4 bytes.
	gostBitsPerSigByte = 4
)

// gostKeyBits returns the size of a GOST R 34.10-2012 key, 256 or 512. It
// returns 0 for a GOST R 34.10-2001 key, which no CertificateVerify algorithm
// here signs with.
func gostKeyBits(key crypto.Signer) int {
	pub, ok := key.Public().(*x509gost.PublicKey)
	if !ok || pub == nil {
		return 0
	}

	switch pub.Algorithm {
	case x509gost.AlgoR341012_256:
		return gostKeyBits256
	case x509gost.AlgoR341012_512:
		return gostKeyBits512
	case x509gost.AlgoR341001:
		return 0
	default:
		return 0
	}
}

// gostSigAlgKeyBits returns the key size a GOST CertificateVerify algorithm
// signs with, or 0 when alg is not a GOST algorithm.
func gostSigAlgKeyBits(alg SigAndHash) int {
	switch alg {
	case sigAlgGOST256, sigAlgGOST256Legacy:
		return gostKeyBits256
	case sigAlgGOST512, sigAlgGOST512Legacy:
		return gostKeyBits512
	default:
		return 0
	}
}

// gostKeyFits reports whether key can sign CertificateVerify under alg.
func gostKeyFits(key crypto.Signer, alg SigAndHash) bool {
	bits := gostSigAlgKeyBits(alg)

	return bits != 0 && bits == gostKeyBits(key)
}

// signGOSTCertificateVerify signs the transcript with key using alg and
// returns the signature in its wire form.
func (c *ClientState) signGOSTCertificateVerify(key crypto.Signer, alg SigAndHash) ([]byte, error) {
	if !gostKeyFits(key, alg) {
		return nil, fmt.Errorf("%w: algorithm 0x%02x%02x, %d-bit key",
			errGOSTSigAlgKeyMismatch, alg.Hash, alg.Sig, gostKeyBits(key))
	}

	bits := gostSigAlgKeyBits(alg)

	newHash := gost.NewStreebog256Hash
	if bits == gostKeyBits512 {
		newHash = gost.NewStreebog512Hash
	}

	digest, err := c.transcript.Sum(newHash)
	if err != nil {
		return nil, fmt.Errorf("tls: CertificateVerify transcript sum: %w", err)
	}

	// Sign takes the digest as hash.Sum returned it and returns s || r.
	sig, err := key.Sign(c.params.Rand, digest, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("tls: CertificateVerify GOST sign: %w", err)
	}

	if len(sig) != bits/gostBitsPerSigByte {
		return nil, fmt.Errorf("%w: %d bytes for a %d-bit key", errGOSTSignatureLength, len(sig), bits)
	}

	// s || r, big-endian halves, becomes LE(r) || LE(s) on the wire.
	wire := slices.Clone(sig)
	slices.Reverse(wire)

	return wire, nil
}

// formatSigAlgs renders signature algorithms as their 16-bit code points, for
// error messages.
func formatSigAlgs(algs []SigAndHash) string {
	if len(algs) == 0 {
		return "none"
	}

	parts := make([]string, len(algs))
	for i, a := range algs {
		parts[i] = fmt.Sprintf("0x%02x%02x", a.Hash, a.Sig)
	}

	return strings.Join(parts, ", ")
}
