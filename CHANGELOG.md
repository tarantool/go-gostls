# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- GOST TLS client authentication accepts a `crypto.Signer` that exposes a
  GOST R 34.10-2012 public key, allowing the private key to stay in an
  external key store.
- Set `Config.RequireClientCertificate` to fail the handshake if the server
  does not request a client certificate. Match this case with
  `errors.Is(err, gostls.ErrClientCertNotRequested)`. The default is unchanged (#55).
- `ConnectionState.ClientCertificateSent` reports whether the client sent a
  non-empty Certificate message during a successful handshake. This does
  not indicate whether the server verified the client certificate chain.

### Changed

### Fixed

## [v0.2.0] - 2026-12-13

Clients can now authenticate with GOST keys, load encrypted private keys and
use OpenSSL cipher strings. The handshake also checks IP addresses without
sending them in SNI and derives the GOST key transport UKM from both hello
randoms.

### Added

- `Config.Time` supplies the clock for certificate verification, including
  GOST chains, without changing connection deadlines (#10).
- `Config.KeyLogWriter` writes TLS 1.2 session secrets in NSS key log format
  for debugging. Anyone with the log can decrypt captured traffic. Never
  enable it in production (#9).
- `CipherSuitesFromOpenSSL` turns an OpenSSL cipher string, such as
  Tarantool's `ssl_ciphers` or go-tlsdialer's `Ciphers`, into
  `Config.CipherSuites`: `HIGH:!aNULL:!MD5`, `ECDHE+AESGCM`, `DEFAULT`,
  `@STRENGTH`, `@SECLEVEL=n` and the GOST suite names are evaluated as
  OpenSSL 3.0 with gost-engine evaluates them, and the suites OpenSSL would
  offer that this package does not implement are reported (#35).
- `DecryptPrivateKeyPEM` decrypts a password-protected private key, trying the
  given passwords in order as OpenSSL-based programs try a password and a
  password file, and returns its DER and format (`PrivateKeyFormat`: PKCS#8,
  PKCS#1 or SEC1). It understands PKCS#8 `ENCRYPTED PRIVATE KEY` with PBES2 —
  PBKDF2 with HMAC-SHA1/SHA-2 or scrypt, and AES-CBC or DES-EDE3-CBC, which is
  what OpenSSL 3 writes, and the GOST forms gost-engine writes: GOST 28147-89
  CFB, Kuznyechik and Magma CTR-ACPKM, with HMAC-Streebog or HMAC-GOST
  R 34.11-94 — as well as the legacy `Proc-Type: 4,ENCRYPTED` PEM encryption.
  The cost of PBKDF2 and scrypt is capped against crafted keys. A wrong
  password is reported as `ErrIncorrectPassword`. Unencrypted keys pass
  through (#34).
- Mutual TLS with a GOST client key: `Certificate.PrivateKey` accepts a GOST
  R 34.10-2012 `*x509gost.PrivateKey`, 256 or 512 bits, such as
  `x509gost.ParsePKCS8PrivateKey` reads from a key written by OpenSSL with the
  GOST engine. The CertificateVerify is signed with `gostr34102012_256` or
  `gostr34102012_512` (RFC 9189), or with OpenSSL's older `0xeeee` / `0xefef`
  code points when the server offers only those, in the byte order OpenSSL
  with gost-engine uses. A GOST R 34.10-2001 key, or a key that does not match
  its leaf certificate, fails the handshake at its start. If the server's
  CertificateRequest offers no algorithm for the key, the handshake fails
  instead of continuing without a client certificate (#33).
- A P-521 ECDSA client key: the CertificateVerify is signed with
  `ecdsa_secp521r1_sha512` (`0x0603`), as `crypto/tls` does. The ClientHello
  offers that algorithm too, so a server may sign its ServerKeyExchange with
  it (#26).
- `X509KeyPair` and `LoadX509KeyPair` build a `Certificate` for mutual TLS
  from PEM, as their `crypto/tls` namesakes do: every `CERTIFICATE` block
  becomes the chain, the key may be PKCS#1, SEC 1 or PKCS#8 — RSA, ECDSA, or
  GOST R 34.10-2012 as gost-engine writes it — and must match the leaf, which
  is set as `Leaf`. `X509KeyPairWithPasswords` does the same for a
  password-protected key, trying the passwords in order; a wrong password is
  reported as `ErrIncorrectPassword` (#5).

### Changed

- go-gostcrypto is updated to v0.2.0, which provides `x509gost.PrivateKey`
  (#33).
- A configured client certificate whose key can sign with none of the
  algorithms the server's CertificateRequest offers fails the handshake with a
  `handshake_failure` alert and an error that names the key type and the
  offered algorithms, e.g. `tls: the server's CertificateRequest offers no
  signature algorithm for the client key (RSA key; server offers 0x0403)`. This
  now holds for RSA and ECDSA keys as it already did for GOST ones. The client
  used to send an empty Certificate and continue, so a server that only
  requests a certificate completed the handshake without client
  authentication and neither side noticed. `crypto/tls` still continues
  anonymously there; this is a deliberate divergence. An ECDSA key on a curve
  other than P-256, P-384 or P-521, such as P-224, is rejected at handshake
  start, as an unsupported key type already was (#26).

### Fixed

- Only the first entry in `Config.Certificates` is validated. An invalid
  later entry no longer prevents a connection, since the client never offers
  it (#25).
- SNI omits IP addresses and strips trailing dots from DNS names.
  `ConnectionState.ServerName` reports the name sent, or an empty string
  for IP addresses. Certificate verification still checks the original
  host, including IP addresses (#24).
- The GOST key transport (suites `0x0081`, `0xFF85`, `0xC102`) took its UKM
  from the first eight bytes of `client_random`. RFC 9189 §4.2.4.2 and OpenSSL
  derive it from both hello randoms: the first eight bytes of the suite hash
  over `client_random | server_random`. A server that reads the UKM from
  ClientKeyExchange, as OpenSSL with gost-engine does, accepted either value;
  one that computes it itself failed the handshake (#32).

## [v0.1.1] - 2026-10-30

Two handshake failures that hid the server's reason now report it: an alert
the server sends instead of its ChangeCipherSpec comes back the way
`crypto/tls` reports it, and the client's second flight leaves in one write,
so a server that closes on the client certificate no longer turns the failure
into a broken pipe.

### Changed

- An alert the server sends during the handshake is reported the way
  `crypto/tls` reports it: a `*net.OpError` with `Op` `"remote error"` whose
  text names the alert, e.g. `remote error: tls: handshake failure`. It used
  to read `tls: received alert level=2 desc=40` (#30).

### Fixed

- A server that answers the client's second flight with an alert instead of
  its ChangeCipherSpec — a mutual-TLS server rejecting a missing client
  certificate, for one — is reported as that alert, not as
  `tls: expected ChangeCipherSpec, got content type 21` (#30).
- The client's second flight — Certificate, ClientKeyExchange,
  CertificateVerify, ChangeCipherSpec, Finished — is sent in one write, as
  `crypto/tls` and OpenSSL send it. A server that rejects the client
  certificate closes the connection as soon as it has read it, and the client
  used to fail now and then on writing the rest of the flight
  (`write: broken pipe`) instead of reading the server's alert (#30).

## [v0.1.0] - 2026-08-06

First public release of go-gostls: a pure-Go, BSD-2-Clause TLS 1.2 client
shaped like `crypto/tls`, speaking both the ordinary AES / ECDHE /
ChaCha20-Poly1305 suites and the GOST suites the standard library does not,
with no OpenSSL, no cgo and no GPL in the module graph.

### Added

- Initial public release of `go-gostls`: a pure-Go TLS 1.2 client shaped like
  `crypto/tls` — `Config`, `Conn` and `Dialer`, with `NewConn` and its
  `crypto/tls` spelling `Client`, the package-level `Dial` and
  `DialWithDialer`, and `Dialer.Dial` / `Dialer.DialContext` (#7).
- GOST cipher suites: `GOST2001-GOST89-GOST89`,
  `GOST2012-GOST8912-GOST8912`, `GOST2012-MAGMA-MAGMAOMAC` and
  `GOST2012-KUZNYECHIK-KUZNYECHIKOMAC`.
- Standard cipher suites: ECDHE / DHE / RSA key exchange with AES-CBC,
  AES-GCM and ChaCha20-Poly1305 record protection.
- GOST key exchange: VKO GOST 2001 / 2012 and GOST-2018 key transport.
- Record protection: GOST 28147-89 CNT+IMIT and CTR-OMAC over Kuznyechik and
  Magma, with CTR-ACPKM rekeying.
- Certificate verification: `RootCAs` / `RootCAPEMs` for ordinary chains and
  `GOSTRoots` / `GOSTIntermediates` for GOST-signed ones (`x509gost`). A
  server certificate that does not parse as X.509 fails the handshake even
  under `InsecureSkipVerify`, matching `crypto/tls`; a certificate
  `crypto/x509` accepts but `x509gost` does not simply has no entry in
  `GOSTPeerCertificates` (#3).
- Mutual TLS client authentication through `Config.Certificates`, laid out as
  `crypto/tls.Certificate`: `Certificate` is a `[][]byte` DER chain (leaf
  first) and the parsed leaf lives in `Leaf`, so intermediates can be
  presented. Handshake messages fragment across records as RFC 5246 §6.2.1
  requires, so a chain over ~16 KB is sendable (#4).
- `Config.MinVersion` / `Config.MaxVersion`, plus the `VersionTLS10`…
  `VersionTLS13` constants. The module speaks TLS 1.2 only; a bound that
  excludes it fails the handshake instead of being ignored (#8).
- `Config.Clone()` (#6).
- `Conn.ConnectionState()`, reporting the negotiated version and suite, the
  effective server name and the peer chain — in stdlib shape and, for the GOST
  key and signature, as `GOSTPeerCertificates` (#3).
- A `NetDialer`'s `Timeout` and `Deadline` bound the TLS handshake as well as
  the TCP connect, matching `crypto/tls` (#7).
- Suite registry helpers `AllSuites()` and `LookupSuiteByName()`, plus the
  build identifier `BackendTag()`.
