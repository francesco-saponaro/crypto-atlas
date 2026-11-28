# Crypto Atlas – spec

## Who it is for

A security engineer who wants to know: **where is our weak cryptography?**

Crypto Atlas looks at the servers an organisation owns and is allowed to scan, lists the cryptography each one uses, and points out what is weak, worst first.

## Assets

An asset is one thing we find and judge. There are two kinds.

**Endpoint: a server that you connect to securely, like a shop's front door.**

- Its id is `host:port`, for example `shop.example.com:443`: the street address and the door number.
- What we record:
  - **TLS version**: which edition of the security rules the server follows. TLS 1.3 is good; TLS 1.0 and 1.1 are old and broken.
  - **Cipher**: the lock on the conversation. Some locks are strong, some are easy to pick.
  - **Key exchange**: how the computer and the server secretly agree on the key to that lock. We note whether it is **post-quantum**, meaning a future quantum computer can't break it.

**Certificate: the ID card a server shows to prove it really is who it says.**

- Its id is its **SHA-256 fingerprint**: a short code worked out from everything on the card. The same card always gives the same fingerprint, and two different cards never do.
- What we record:
  - **Key type and size**: what the card's security is made of, for example RSA 2048. Bigger is stronger.
  - **Signature algorithm**: the stamp that proves the card is genuine. SHA-1 can now be forged; SHA-256 is fine.
  - **Expiry**: the card's end date.

**Why these ids:** both sensors write them down the same way. When the TLS probe and Nmap both report `shop.example.com:443`, or the same fingerprint, Crypto Atlas knows it is one thing seen twice, not two things.

**The link: an endpoint presents a certificate.** Several servers can show the same certificate. If that certificate is weak, it is one problem, not several: replace it once and every server using it is fixed. These links are the dependency map, and they show the security engineer which single fix helps the most.

## Applications

An application is a named group of endpoints that the user defines, for example "Shop" = `shop.example.com:443` and `api.shop.example.com:443`.

Each application gets a **readiness score**: how much of its cryptography is safe today and ready for quantum computers. This is how a security engineer thinks about it: "is the Shop ready?"

## Sensors in version 1

1. **The TLS probe**, written in this project: it connects to a server and records the TLS version, the cipher, the key exchange and the certificates.
2. **Nmap** with its `ssl-enum-ciphers` script: it lists every TLS version and cipher a server accepts, not only the one it picks first.

Only these two before 7 December, because two sensors working end to end are worth more than four half-built. Both look at the same servers, so correlation has real work to do.

Both sensors only scan hosts on an allow-list: you scan only what you own or have written permission to test.

After the interview: a file scanner for certificates and keys on disk, and Semgrep for weak cryptography in source code.

## Correlation

When both sensors report the same endpoint or certificate, it is stored **once**, and we keep **both reports as evidence**: which sensor saw it, what it saw, and when.

When the sensors disagree, for example the probe sees only TLS 1.3 but Nmap finds the server also accepts TLS 1.0, we don't pick one and throw the other away. We keep both, and the endpoint is judged by the **weakest** thing any sensor found. An attacker only needs the weakest option to be accepted.

## Done means

1. One command scans a short list of public test servers: deliberately weak ones from badssl.com and one modern site that uses post-quantum key exchange.
2. Both sensors send their results to the API.
3. The web app shows:
   - every endpoint and certificate, with which sensors saw it
   - the findings, worst first
   - a readiness score for each application
   - for each certificate, which servers use it
4. Three guardrails, shown live:
   - scanning a host that isn't on the allow-list is refused
   - a broken upload is rejected with a clear reason
   - CI goes red when a test fails, and the change can't be merged
5. It works from a fresh clone with one command, all tests pass, and the README explains it.

## Out of scope for now

- The file scanner and Semgrep (after the interview)
- CBOM export
- The KEV rule (exploited vulnerabilities list)
- Other sensors, cloud and source code
- Users, logins and multiple organisations
