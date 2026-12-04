# openssl_ext

[![CI](https://github.com/spider-gazelle/openssl_ext/actions/workflows/ci.yml/badge.svg)](https://github.com/spider-gazelle/openssl_ext/actions/workflows/ci.yml)

OpenSSL C Bindings for Crystal (and other extensions)

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  openssl_ext:
    github: spider-gazelle/openssl_ext
```

## Usage

```crystal
require "openssl_ext"
```

See `spec/rsa_spec.cr`, `spec/ec_spec.cr` and `spec/x509_spec.cr` for usage in depth.
The bindings closely follows the API for https://ruby-doc.org/stdlib-2.4.0/libdoc/openssl/rdoc/OpenSSL/PKey/RSA.html

**Encoding with a passphrase is not yet supported as OpenSSL fails silently without any errors (in order to fix).**

### AES-GCM and ECDH

Set `cipher.auth_data` to the header bytes after setting the key and IV and before
calling `cipher.update`. After encryption finishes with `cipher.final`, read
`cipher.gcm_tag`. For decryption, supply the same AAD and set `cipher.gcm_tag`
before `cipher.final`. Use the decrypted bytes only after `cipher.final` succeeds.

`OpenSSL::PKey::EC.compute_shared_secret(private_key, peer_public_key)` returns the
raw ECDH shared secret for use with a key derivation function.

### Ed25519, Ed448, and ML-DSA

`OpenSSL::PKey::OneShot` accepts PKCS#8 private keys and SubjectPublicKeyInfo
public keys in PEM. Raw keys take an explicit algorithm.

```crystal
signing_key = OpenSSL::PKey::OneShot.from_private_key(seed, :ed25519)
verification_key = OpenSSL::PKey::OneShot.from_public_key(signing_key.public_pem)
signature = signing_key.sign(message)
verification_key.verify(signature, message)
```

Ed25519 requires OpenSSL 1.1.1 or later, or LibreSSL 3.7 or later. Ed448 requires
OpenSSL 1.1.1 or later. The `:mldsa44`, `:mldsa65`, and `:mldsa87` algorithms
require OpenSSL 3.5 or later and accept 32-byte private seeds.

## Contributors

- [cimrie](https://github.com/cimrie) Connor Imrie - creator, maintainer
