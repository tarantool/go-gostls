// Package gostls implements a TLS 1.2 client with a crypto/tls-shaped API.
//
// It speaks the ordinary AES / ECDHE / ChaCha20-Poly1305 suites and, in
// addition, the GOST suites that the standard library does not: GOST 28147-89,
// Kuznyechik and Magma in CTR-OMAC mode, and the VKO / GOST-2018 key exchanges.
// The implementation is pure Go, builds with CGO_ENABLED=0, and links no GPL
// code; the GOST primitives come from
// [github.com/tarantool/go-gostcrypto], GOST-signed X.509 from its
// [github.com/tarantool/go-gostcrypto/x509gost] subpackage.
//
// # Scope
//
// This implementation is TLS 1.2 only. TLS 1.3, session resumption,
// renegotiation, ALPN extensibility, and 0-RTT are not supported.
// There is no server role.
//
// # Cipher suites
//
// AES-128-CBC, AES-256-CBC, AES-128-GCM, AES-256-GCM, and CHACHA20-POLY1305
// (RFC 7905) suites are included in the default negotiation set. GOST suites
// are registered in every build but are not offered by default; request them
// explicitly via [Config.CipherSuites], resolving the ID with
// [LookupSuiteByName]. [CipherSuitesFromOpenSSL] builds that list from an
// OpenSSL cipher string, such as "HIGH:!aNULL" or
// "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC:ECDHE+AESGCM".
//
// # Usage
//
// [Dial] returns a *[Conn] after the TLS handshake:
//
//	conn, err := gostls.Dial("tcp", "example.com:443", nil)
//	if err != nil {
//		return err
//	}
//	defer conn.Close()
//
// To bound both the dial and handshake with a context, use [Dialer.DialContext]:
//
//	d := &gostls.Dialer{
//		Config: &gostls.Config{ServerName: "example.com"},
//	}
//
//	conn, err := d.DialContext(ctx, "tcp", "example.com:443")
//	if err != nil {
//		return err
//	}
//	defer conn.Close()
//
// [Dialer.DialContext] returns a net.Conn holding a *[Conn].
//
// To negotiate a GOST suite, name it explicitly:
//
//	id, ok := gostls.LookupSuiteByName("GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")
//	if !ok {
//		return errors.New("suite not registered")
//	}
//
//	cfg.CipherSuites = []uint16{id}
//
// Ordinary chains are verified against [Config.RootCAs] or
// [Config.RootCAPEMs]; GOST-signed server certificates are verified against
// [Config.GOSTRoots].
//
// # Client certificates
//
// For mutual TLS, [X509KeyPair] and [LoadX509KeyPair] build a [Certificate]
// from PEM the way their crypto/tls namesakes do: the whole chain, an RSA,
// ECDSA or GOST R 34.10-2012 key in PKCS#1, SEC 1 or PKCS#8, checked against
// the leaf certificate:
//
//	cert, err := gostls.LoadX509KeyPair("client.crt", "client.key")
//	if err != nil {
//		return err
//	}
//
//	cfg.Certificates = []gostls.Certificate{cert}
//
// To require presentation even when the server would accept an anonymous
// connection, set [Config.RequireClientCertificate]. Otherwise, inspect
// [ConnectionState.ClientCertificateSent] after the handshake. Neither
// reports whether the server verified the chain.
//
// # Password-protected keys
//
// [X509KeyPairWithPasswords] takes a key encrypted by OpenSSL or gost-engine —
// PKCS#8 with PBKDF2 or scrypt, or the legacy PEM encryption — and tries a
// list of passwords in order, the way OpenSSL-based programs try a password
// and then a password file:
//
//	passwords := append([]string{password}, filePasswords...)
//
//	cert, err := gostls.X509KeyPairWithPasswords(certPEM, keyPEM, passwords...)
//	if err != nil {
//		return err // errors.Is(err, gostls.ErrIncorrectPassword) for a wrong password.
//	}
//
// [DecryptPrivateKeyPEM] does the decryption alone and returns the key's DER
// for the parser its [PrivateKeyFormat] names:
//
//	der, format, err := gostls.DecryptPrivateKeyPEM(keyPEM, passwords...)
//	if err != nil {
//		return err
//	}
//
//	key, err := x509.ParsePKCS8PrivateKey(der) // For gostls.PrivateKeyFormatPKCS8.
package gostls
