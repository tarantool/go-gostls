package gostls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/tarantool/go-gostcrypto/x509gost"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// pemTypeCertificate is the PEM block type of an X.509 certificate.
const pemTypeCertificate = "CERTIFICATE"

// Sentinel errors for static err113 compliance.
var (
	// errKeyPairNoPEM is returned when the certificate input holds no PEM data.
	errKeyPairNoPEM = errors.New("tls: failed to find any PEM data in certificate input")
	// errKeyPairNoCertificate is returned when the certificate input holds PEM
	// data but no CERTIFICATE block.
	errKeyPairNoCertificate = errors.New("tls: failed to find certificate PEM data in certificate input")
	// errKeyPairSwapped is returned when the certificate input holds a private
	// key but no certificate.
	errKeyPairSwapped = errors.New(
		"tls: failed to find certificate PEM data in certificate input, but did find a private key; " +
			"PEM inputs may have been switched",
	)
	// errKeyPairCertInKeyInput is returned when the key input holds a
	// certificate but no private key.
	errKeyPairCertInKeyInput = errors.New(
		"tls: found a certificate rather than a key in the PEM for the private key",
	)
	// errKeyPairUnsupportedKey is wrapped with the type of a key this package
	// cannot sign with, such as an Ed25519 key.
	errKeyPairUnsupportedKey = errors.New(
		"tls: unsupported private key type; want RSA, ECDSA or GOST R 34.10-2012",
	)
	// errKeyPairUnsupportedCert is returned for a leaf certificate whose
	// public key algorithm neither crypto/x509 nor x509gost knows.
	errKeyPairUnsupportedCert = errors.New(
		"tls: unsupported certificate public key algorithm; want RSA, ECDSA or GOST R 34.10-2012",
	)
	// errKeyPairGOST2001 is returned for a GOST R 34.10-2001 key.
	errKeyPairGOST2001 = errors.New(
		"tls: GOST R 34.10-2001 private keys are not supported; use a GOST R 34.10-2012 key",
	)
	// errKeyPairTypeMismatch is wrapped with both key types when the private
	// key is of another kind than the leaf certificate's public key.
	errKeyPairTypeMismatch = errors.New("tls: private key type does not match public key type")
	// errKeyPairMismatch is returned when the private key is of the right kind
	// but does not belong to the leaf certificate.
	errKeyPairMismatch = errors.New("tls: private key does not match public key")
)

// X509KeyPair parses a public/private key pair from a pair of PEM encoded
// data, as crypto/tls.X509KeyPair does, and returns a Certificate ready for
// Config.Certificates.
//
// Every CERTIFICATE block of certPEMBlock goes into the chain, in order, the
// leaf first; other blocks are skipped. The first private key block of
// keyPEMBlock is used, and blocks that are not private keys, such as
// "EC PARAMETERS" or a certificate, are skipped, so one file holding both the
// certificate and the key can be passed as both arguments.
//
// The key may be PKCS#1 ("RSA PRIVATE KEY"), SEC 1 ("EC PRIVATE KEY") or
// PKCS#8 ("PRIVATE KEY"). A PKCS#8 key may be RSA, ECDSA, or GOST R 34.10-2012
// with a 256-bit or 512-bit key, as OpenSSL with gost-engine writes it; the
// latter gives a *x509gost.PrivateKey. Ed25519 and GOST R 34.10-2001 keys are
// rejected, since this package cannot sign with them. The key must match the
// public key of the leaf certificate, which is parsed into Leaf.
//
// An encrypted key is an error that wraps ErrIncorrectPassword; decrypt it
// with X509KeyPairWithPasswords.
func X509KeyPair(certPEMBlock, keyPEMBlock []byte) (Certificate, error) {
	cert, err := x509KeyPair(certPEMBlock, keyPEMBlock, nil)
	if errors.Is(err, ErrIncorrectPassword) {
		return Certificate{}, fmt.Errorf("%w; use X509KeyPairWithPasswords to supply the password", err)
	}

	return cert, err
}

// X509KeyPairWithPasswords is X509KeyPair for a key that may be encrypted.
// The passwords are tried in order, as DecryptPrivateKeyPEM describes, which
// also lists the encryptions understood; an unencrypted key is used as it is.
// If none of the passwords decrypts the key, the error wraps
// ErrIncorrectPassword.
//
// It serves configurations in the OpenSSL style, with a password and a
// password file:
//
//	passwords := append([]string{password}, passwordFileLines...)
//
//	cert, err := gostls.X509KeyPairWithPasswords(certPEM, keyPEM, passwords...)
func X509KeyPairWithPasswords(certPEMBlock, keyPEMBlock []byte, passwords ...string) (Certificate, error) {
	return x509KeyPair(certPEMBlock, keyPEMBlock, passwords)
}

// LoadX509KeyPair reads and parses a public/private key pair from a pair of
// files, as crypto/tls.LoadX509KeyPair does. The files must contain PEM
// encoded data; see X509KeyPair. For an encrypted key, read the files and call
// X509KeyPairWithPasswords.
func LoadX509KeyPair(certFile, keyFile string) (Certificate, error) {
	certPEMBlock, err := os.ReadFile(certFile) //nolint:gosec // Reading the file the caller names is the point.
	if err != nil {
		return Certificate{}, fmt.Errorf("tls: read certificate: %w", err)
	}

	keyPEMBlock, err := os.ReadFile(keyFile) //nolint:gosec // Reading the file the caller names is the point.
	if err != nil {
		return Certificate{}, fmt.Errorf("tls: read private key: %w", err)
	}

	return X509KeyPair(certPEMBlock, keyPEMBlock)
}

// x509KeyPair implements X509KeyPair and X509KeyPairWithPasswords.
func x509KeyPair(certPEMBlock, keyPEMBlock []byte, passwords []string) (Certificate, error) {
	chain, err := certificateChainPEM(certPEMBlock)
	if err != nil {
		return Certificate{}, err
	}

	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return Certificate{}, fmt.Errorf("tls: failed to parse certificate: %w", err)
	}

	key, err := parseKeyPairPrivateKey(keyPEMBlock, passwords)
	if err != nil {
		return Certificate{}, err
	}

	err = checkKeyMatchesLeaf(key, leaf)
	if err != nil {
		return Certificate{}, err
	}

	return Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

// certificateChainPEM returns the DER of every CERTIFICATE block in certPEM.
func certificateChainPEM(certPEM []byte) ([][]byte, error) {
	var (
		chain       [][]byte
		sawPEM      bool
		sawKeyBlock bool
	)

	for rest := certPEM; ; {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		sawPEM = true

		switch {
		case block.Type == pemTypeCertificate:
			chain = append(chain, block.Bytes)
		case isPrivateKeyPEMType(block.Type):
			sawKeyBlock = true
		}
	}

	switch {
	case len(chain) > 0:
		return chain, nil
	case sawKeyBlock:
		return nil, errKeyPairSwapped
	case sawPEM:
		return nil, errKeyPairNoCertificate
	default:
		return nil, errKeyPairNoPEM
	}
}

// isPrivateKeyPEMType reports whether a PEM block type names a private key,
// encrypted or not.
func isPrivateKeyPEMType(blockType string) bool {
	return strings.HasSuffix(blockType, pemTypePKCS8)
}

// parseKeyPairPrivateKey decrypts the first private key in keyPEM if needed
// and parses it into a key this package can sign with.
func parseKeyPairPrivateKey(keyPEM []byte, passwords []string) (crypto.PrivateKey, error) {
	der, format, err := DecryptPrivateKeyPEM(keyPEM, passwords...)

	switch {
	case errors.Is(err, errNoPrivateKeyPEM) && hasCertificatePEM(keyPEM):
		return nil, errKeyPairCertInKeyInput
	case err != nil:
		return nil, err
	}

	var key crypto.PrivateKey

	switch format {
	case PrivateKeyFormatPKCS1:
		key, err = x509.ParsePKCS1PrivateKey(der)
	case PrivateKeyFormatSEC1:
		key, err = x509.ParseECPrivateKey(der)
	case PrivateKeyFormatPKCS8:
		key, err = parsePKCS8PrivateKey(der)
	}

	if err != nil {
		return nil, fmt.Errorf("tls: failed to parse %s private key: %w", format, err)
	}

	switch k := key.(type) {
	case *rsa.PrivateKey, *ecdsa.PrivateKey:
		return key, nil
	case *x509gost.PrivateKey:
		if gostPublicKey(k).Algorithm == x509gost.AlgoR341001 {
			return nil, errKeyPairGOST2001
		}

		return key, nil
	default:
		return nil, fmt.Errorf("%w: got %T", errKeyPairUnsupportedKey, key)
	}
}

// hasCertificatePEM reports whether data holds a CERTIFICATE PEM block.
func hasCertificatePEM(data []byte) bool {
	for rest := data; ; {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			return false
		}

		if block.Type == pemTypeCertificate {
			return true
		}
	}
}

// parsePKCS8PrivateKey parses a PKCS#8 PrivateKeyInfo with x509gost if its
// algorithm is a GOST R 34.10 one, and with crypto/x509 otherwise.
func parsePKCS8PrivateKey(der []byte) (crypto.PrivateKey, error) {
	if isGOSTPKCS8(der) {
		return x509gost.ParsePKCS8PrivateKey(der) //nolint:wrapcheck // Wrapped by the caller.
	}

	return x509.ParsePKCS8PrivateKey(der) //nolint:wrapcheck // Wrapped by the caller.
}

// isGOSTPKCS8 reports whether der is a PKCS#8 PrivateKeyInfo whose algorithm
// is GOST R 34.10-2001 or GOST R 34.10-2012:
//
//	PrivateKeyInfo ::= SEQUENCE {
//	  version             INTEGER,
//	  privateKeyAlgorithm AlgorithmIdentifier,
//	  ... }
//	AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, ... }
func isGOSTPKCS8(der []byte) bool {
	var (
		input     = cryptobyte.String(der)
		info      cryptobyte.String
		algID     cryptobyte.String
		algorithm asn1.ObjectIdentifier
	)

	if !input.ReadASN1(&info, cbasn1.SEQUENCE) || !info.SkipASN1(cbasn1.INTEGER) ||
		!info.ReadASN1(&algID, cbasn1.SEQUENCE) || !algID.ReadASN1ObjectIdentifier(&algorithm) {
		return false
	}

	return algorithm.Equal(x509gost.OIDPublicKeyGOSTR341001) ||
		algorithm.Equal(x509gost.OIDPublicKeyGOSTR341012_256) ||
		algorithm.Equal(x509gost.OIDPublicKeyGOSTR341012_512)
}

// gostPublicKey returns the public key of a GOST private key.
func gostPublicKey(key crypto.Signer) *x509gost.PublicKey {
	pub, _ := key.Public().(*x509gost.PublicKey)

	return pub
}

// checkKeyMatchesLeaf checks that key is the private key of the leaf
// certificate: RSA and ECDSA keys as crypto/tls checks them, GOST keys with
// gostPublicKeysMatch.
func checkKeyMatchesLeaf(key crypto.PrivateKey, leaf *x509.Certificate) error {
	switch leafPub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		priv, ok := key.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("%w: %T and an RSA certificate", errKeyPairTypeMismatch, key)
		}

		if !leafPub.Equal(&priv.PublicKey) {
			return errKeyPairMismatch
		}
	case *ecdsa.PublicKey:
		priv, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("%w: %T and an ECDSA certificate", errKeyPairTypeMismatch, key)
		}

		if !leafPub.Equal(&priv.PublicKey) {
			return errKeyPairMismatch
		}
	case nil:
		// crypto/x509 does not know the GOST algorithms: it parses a GOST
		// certificate but leaves its public key nil.
		return checkGOSTKeyMatchesLeaf(key, leaf)
	default:
		return fmt.Errorf("%w: %T and a %s certificate", errKeyPairTypeMismatch, key, leaf.PublicKeyAlgorithm)
	}

	return nil
}

// checkGOSTKeyMatchesLeaf checks that key is the GOST private key of a leaf
// certificate crypto/x509 could not take the public key of.
func checkGOSTKeyMatchesLeaf(key crypto.PrivateKey, leaf *x509.Certificate) error {
	gostLeaf, err := x509gost.ParseCertificate(leaf.Raw)
	if err != nil {
		return fmt.Errorf("tls: failed to parse certificate: %w", err)
	}

	leafPub := gostLeaf.GOSTPublicKey()
	if leafPub == nil {
		return errKeyPairUnsupportedCert
	}

	priv, ok := key.(*x509gost.PrivateKey)
	if !ok {
		return fmt.Errorf("%w: %T and a GOST certificate", errKeyPairTypeMismatch, key)
	}

	if !gostPublicKeysMatch(gostPublicKey(priv), leafPub) {
		return errKeyPairMismatch
	}

	return nil
}

// gostPublicKeysMatch reports whether a GOST private key whose public key is
// keyPub belongs to a certificate carrying certPub. It compares the algorithm
// and the point, not the curve OID as PublicKey.Equal does: one curve goes by
// more than one OID (CryptoPro-A is TC26 256-bit paramSetB), so a key and a
// certificate written by different tools may name it differently.
func gostPublicKeysMatch(keyPub, certPub *x509gost.PublicKey) bool {
	return keyPub != nil && certPub != nil &&
		keyPub.Algorithm == certPub.Algorithm && bytes.Equal(keyPub.Raw, certPub.Raw)
}
