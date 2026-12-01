# Test fixtures

Throwaway, self-signed certificates made only for the tests. They are not used anywhere else and protect nothing.

| File | What it is |
| --- | --- |
| `rsa-sha256.crt` / `.key` | RSA 2048, signed with SHA-256, for `localhost`. The tests' local TLS server uses it |
| `ec-p256.crt` / `.key` | EC P-256, signed with ECDSA SHA-256, for `localhost` |
| `rsa-sha1.crt` | RSA 2048, signed with SHA-1 (weak on purpose). No key: only its details are read |

Made with `openssl req -x509 -newkey ... -days 3650 -nodes`. The `.key` files are private keys on purpose, so they are
listed in `.secretlintignore`; no other private key is ever allowed in the repo.

## Nmap reports (`nmap/`)

Real, unedited XML from `pnpm nmap` on 1 Dec 2026 (Nmap 7.993, `-Pn -sT -sV --script ssl-enum-ciphers,vulners`),
copied from `runs/2026-12-01-nmap/`. Chosen to cover each case the parser must handle:

| File | Case |
| --- | --- |
| `tls-v1-0.badssl.com_1010.xml` | One TLS version only |
| `tls-v1-2.badssl.com_1012.xml` | 22 ciphers, including DH 1024 and RSA key exchange |
| `pq.cloudflareresearch.com_443.xml` | All four versions, post-quantum at TLS 1.3, a 3DES warning at TLS 1.0 |
| `ecc256.badssl.com_443.xml` | Only TLS 1.1 seen, where the probe saw 1.0 to 1.2: a sensor disagreement |
| `rsa2048.badssl.com_443.xml` | No TLS data at all (`tcpwrapped`) |
