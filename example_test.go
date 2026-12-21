package gostls_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	stdtls "crypto/tls"

	"github.com/tarantool/go-gostcrypto/x509gost"

	"github.com/tarantool/go-gostls"
	"github.com/tarantool/go-gostls/internal/testutil"
)

// Example dials a TLS 1.2 server, completes the handshake, and exchanges
// application data. The server here is an in-process crypto/tls echo server
// using a freshly generated CA, so the example is self-contained.
func Example() {
	srv := newExampleServer()
	defer srv.Close()

	d := &gostls.Dialer{
		Config: &gostls.Config{
			// Trust only the example CA. In production, omit RootCAs/RootCAPEMs
			// to use the host's system trust store.
			RootCAPEMs: [][]byte{srv.CACertPEM},
			ServerName: "test.example.com",
		},
	}

	// On error these print and return rather than calling log.Fatal, so the
	// deferred Close calls still run and the mismatch surfaces as a failed
	// Output comparison instead of a killed test binary.
	conn, err := d.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		fmt.Println("dial:", err)

		return
	}

	defer func() { _ = conn.Close() }()

	_, err = conn.Write([]byte("ping"))
	if err != nil {
		fmt.Println("write:", err)

		return
	}

	buf := make([]byte, 4)

	_, err = io.ReadFull(conn, buf)
	if err != nil {
		fmt.Println("read:", err)

		return
	}

	fmt.Printf("server echoed: %s\n", buf)

	// Output: server echoed: ping
}

// ExampleConn_ConnectionState inspects the handshake completed by Dial.
func ExampleConn_ConnectionState() {
	srv := newExampleServer()
	defer srv.Close()

	conn, err := gostls.Dial("tcp", srv.Addr, &gostls.Config{
		RootCAPEMs: [][]byte{srv.CACertPEM},
		ServerName: "test.example.com",
		// Offer one suite so the output is independent of server preferences.
		CipherSuites: []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
	if err != nil {
		fmt.Println("dial:", err)

		return
	}

	defer func() { _ = conn.Close() }()

	state := conn.ConnectionState()
	fmt.Println("server name:", state.ServerName)
	fmt.Println("TLS 1.2:", state.Version == gostls.VersionTLS12)
	fmt.Printf("cipher suite: 0x%04X\n", state.CipherSuite)
	fmt.Println("client certificate sent:", state.ClientCertificateSent)

	// Output:
	// server name: test.example.com
	// TLS 1.2: true
	// cipher suite: 0xC02F
	// client certificate sent: false
}

// ExampleConfig_requireClientCertificate refuses to proceed when the server
// does not ask for a client certificate.
func ExampleConfig_requireClientCertificate() {
	srv := newExampleServer()
	defer srv.Close()

	cert, err := gostls.LoadX509KeyPair("testdata/keypair/gost256.crt", "testdata/privatekey/gost256.pk8.pem")
	if err != nil {
		fmt.Println("load:", err)

		return
	}

	conn, err := gostls.Dial("tcp", srv.Addr, &gostls.Config{
		RootCAPEMs:               [][]byte{srv.CACertPEM},
		ServerName:               "test.example.com",
		Certificates:             []gostls.Certificate{cert},
		RequireClientCertificate: true,
	})
	if errors.Is(err, gostls.ErrClientCertNotRequested) {
		fmt.Println("server did not request a client certificate")

		return
	}

	if err != nil {
		fmt.Println("dial:", err)

		return
	}

	defer func() { _ = conn.Close() }()

	fmt.Println(conn.ConnectionState().ClientCertificateSent)

	// Output: server did not request a client certificate
}

// ExampleConfig_cipherSuites shows how to request a specific cipher suite —
// here a GOST suite, which is registered in every build but is not offered by
// default. Resolve the IANA ID by name and set it on Config.CipherSuites.
func ExampleConfig_cipherSuites() {
	id, ok := gostls.LookupSuiteByName("GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")
	if !ok {
		fmt.Println("GOST suite not registered")

		return
	}

	cfg := &gostls.Config{
		ServerName:   "gost.example.com",
		CipherSuites: []uint16{id}, // offer only this suite.
	}

	fmt.Printf("offering 0x%04X (%d suite)\n", cfg.CipherSuites[0], len(cfg.CipherSuites))

	// Output: offering 0xC100 (1 suite)
}

// ExampleCertificate_gostKey authenticates the client with a certificate on a
// GOST R 34.10-2012 key, the files OpenSSL with the GOST engine writes. The
// key is PKCS#8; x509gost.ParsePKCS8PrivateKey reads it.
func ExampleCertificate_gostKey() {
	certPEM := testutil.Must(os.ReadFile("testdata/gostclient/client256a.crt"))
	keyPEM := testutil.Must(os.ReadFile("testdata/gostclient/client256a.key"))

	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)

	key, err := x509gost.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		fmt.Println(err)

		return
	}

	id, _ := gostls.LookupSuiteByName("GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")

	cfg := &gostls.Config{
		ServerName:   "gost.example.com",
		CipherSuites: []uint16{id},
		Certificates: []gostls.Certificate{{
			Certificate: [][]byte{certBlock.Bytes},
			PrivateKey:  key,
		}},
	}

	if pub, ok := key.Public().(*x509gost.PublicKey); ok {
		fmt.Printf("%d client certificate on a %v key\n", len(cfg.Certificates), pub.Algorithm)
	}

	// Output: 1 client certificate on a GOST R 34.10-2012/256 key
}

// ExampleLookupSuiteByName resolves a suite name to its IANA cipher suite ID.
func ExampleLookupSuiteByName() {
	id, ok := gostls.LookupSuiteByName("ECDHE-RSA-AES128-GCM-SHA256")
	fmt.Printf("0x%04X %t\n", id, ok)

	_, ok = gostls.LookupSuiteByName("NO-SUCH-SUITE")
	fmt.Println(ok)

	// Output:
	// 0xC02F true
	// false
}

// ExampleCipherSuitesFromOpenSSL turns the cipher string of an OpenSSL-based
// client into Config.CipherSuites and reports the suites the move loses.
func ExampleCipherSuitesFromOpenSSL() {
	ids, unsupported, err := gostls.CipherSuitesFromOpenSSL(
		"ECDHE+aECDSA+AESGCM:ECDHE-ECDSA-AES256-CCM:GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")
	if err != nil {
		fmt.Println(err)

		return
	}

	cfg := &gostls.Config{ServerName: "example.com", CipherSuites: ids}

	for _, id := range cfg.CipherSuites {
		fmt.Printf("0x%04X\n", id)
	}

	fmt.Println("not implemented:", unsupported)

	// Output:
	// 0xC02C
	// 0xC02B
	// 0xC100
	// not implemented: [ECDHE-ECDSA-AES256-CCM]
}

// ExampleLoadX509KeyPair loads a client certificate for mutual TLS: the chain
// file holds the leaf and its intermediate CA, and the key is a GOST
// R 34.10-2012 key written by OpenSSL with gost-engine.
func ExampleLoadX509KeyPair() {
	cert, err := gostls.LoadX509KeyPair("testdata/keypair/gost256.crt", "testdata/privatekey/gost256.pk8.pem")
	if err != nil {
		fmt.Println("load:", err)

		return
	}

	fmt.Println(len(cert.Certificate), cert.Leaf.Subject.CommonName)
	fmt.Printf("%T\n", cert.PrivateKey)

	// The pair goes into the configuration as it is:
	//
	//	cfg := &gostls.Config{Certificates: []gostls.Certificate{cert}}

	// Output:
	// 1 gost256 client
	// *x509gost.PrivateKey
}

// ExampleX509KeyPairWithPasswords loads a certificate chain and a
// password-protected key, trying a configured password and then the lines of
// a password file, as OpenSSL-based programs do.
func ExampleX509KeyPairWithPasswords() {
	certPEM, err := os.ReadFile("testdata/keypair/p256-chain.crt")
	if err != nil {
		fmt.Println("read:", err)

		return
	}

	keyPEM, err := os.ReadFile("testdata/privatekey/p256-pbes2-aes128-sha1.pem")
	if err != nil {
		fmt.Println("read:", err)

		return
	}

	_, err = gostls.X509KeyPair(certPEM, keyPEM)
	fmt.Println(errors.Is(err, gostls.ErrIncorrectPassword))

	password := "wrong"
	passwordFile := []string{"also-wrong", "secret"}

	cert, err := gostls.X509KeyPairWithPasswords(certPEM, keyPEM, append([]string{password}, passwordFile...)...)
	if err != nil {
		fmt.Println("load:", err)

		return
	}

	fmt.Println(len(cert.Certificate), cert.Leaf.Subject.CommonName)
	fmt.Printf("%T\n", cert.PrivateKey)

	// Output:
	// true
	// 2 p256 client
	// *ecdsa.PrivateKey
}

// ExampleDecryptPrivateKeyPEM loads a password-protected key the way an
// OpenSSL-based program does with a password and a password file: the
// candidates are tried in order. The key here was written by
// `openssl genpkey -algorithm RSA -aes256`.
func ExampleDecryptPrivateKeyPEM() {
	keyPEM, err := os.ReadFile("testdata/privatekey/rsa2048-genpkey-aes256.pem")
	if err != nil {
		fmt.Println("read:", err)

		return
	}

	_, _, err = gostls.DecryptPrivateKeyPEM(keyPEM, "wrong")
	fmt.Println(errors.Is(err, gostls.ErrIncorrectPassword))

	// The configured password first, then each line of a password file.
	der, format, err := gostls.DecryptPrivateKeyPEM(keyPEM, "wrong", "also-wrong", "secret")
	if err != nil {
		fmt.Println("decrypt:", err)

		return
	}

	// The DER goes to the parser its format names; the result is ready for
	// Certificate.PrivateKey.
	if format != gostls.PrivateKeyFormatPKCS8 {
		fmt.Println("unexpected format:", format)

		return
	}

	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		fmt.Println("parse:", err)

		return
	}

	fmt.Printf("%s %T\n", format, key)

	// Output:
	// true
	// PKCS#8 *rsa.PrivateKey
}

// ExampleAllSuites iterates the registered cipher suites. The order is stable
// but unspecified, so this example reports whether a known suite is present
// rather than printing the whole list.
func ExampleAllSuites() {
	want := "GOST2012-MAGMA-MAGMAOMAC"
	found := false

	for _, s := range gostls.AllSuites() {
		if s.Name == want {
			found = true

			break
		}
	}

	fmt.Printf("%s registered: %t\n", want, found)

	// Output: GOST2012-MAGMA-MAGMAOMAC registered: true
}

// ExampleBackendTag reports which TLS backend is compiled in. The pure-Go
// gostls module always reports "default"; the cgo OpenSSL backend (in the
// separate dialer module) reports "openssl".
func ExampleBackendTag() {
	fmt.Println(gostls.BackendTag())

	// Output: default
}

// exampleServer is a minimal in-process crypto/tls 1.2 echo server used by
// Example. It is helper machinery, not part of the documented API.

type exampleServer struct {
	Addr      string
	CACertPEM []byte
	listener  net.Listener
}

func (s *exampleServer) Close() { _ = s.listener.Close() }

// newExampleServer generates a CA + leaf certificate for "test.example.com"
// and starts a TLS 1.2 listener that echoes whatever it receives. It panics on
// any error (via testutil.Must), which is acceptable for an example.
func newExampleServer() *exampleServer {
	caKey := testutil.Must(rsa.GenerateKey(rand.Reader, 2048))

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	caDER := testutil.Must(x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey))
	caCert := testutil.Must(x509.ParseCertificate(caDER))
	leafKey := testutil.Must(rsa.GenerateKey(rand.Reader, 2048))

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	leafDER := testutil.Must(x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey))

	// G402 reads MaxVersion as "too low", but pinning it is the point: gostls
	// speaks TLS 1.2 only, so this example's server has to stay there.
	cfg := &stdtls.Config{ //nolint:gosec
		Certificates: []stdtls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
		MinVersion: stdtls.VersionTLS12,
		MaxVersion: stdtls.VersionTLS12,
	}

	ln := testutil.Must(stdtls.Listen("tcp", "127.0.0.1:0", cfg))

	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return // listener closed.
			}

			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()

				buf := make([]byte, 4096)
				for {
					n, readErr := conn.Read(buf)
					if readErr != nil {
						return
					}

					_, writeErr := conn.Write(buf[:n])
					if writeErr != nil {
						return
					}
				}
			}(c)
		}
	}()

	return &exampleServer{
		Addr:      ln.Addr().String(),
		CACertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		listener:  ln,
	}
}
