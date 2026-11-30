# Test fixtures

Throwaway, self-signed certificates made only for the tests. They are not used anywhere else and protect nothing.

| File | What it is |
| --- | --- |
| `rsa-sha256.crt` / `.key` | RSA 2048, signed with SHA-256, for `localhost`. The tests' local TLS server uses it |
| `ec-p256.crt` / `.key` | EC P-256, signed with ECDSA SHA-256, for `localhost` |
| `rsa-sha1.crt` | RSA 2048, signed with SHA-1 (weak on purpose). No key: only its details are read |

Made with `openssl req -x509 -newkey ... -days 3650 -nodes`. The `.key` files are private keys on purpose, so they are
listed in `.secretlintignore`; no other private key is ever allowed in the repo.
