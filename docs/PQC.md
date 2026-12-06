# Post-quantum readiness (PQC)

CONTENTUM Check is a **PQC Security Check**: every run reports post-quantum readiness first, then all existing security
checks unchanged. The PQC part is passive and scored on its own, so the main score and grade stay comparable with earlier
releases.

## Why now

- NIST published the first post-quantum standards in August 2024: ML-KEM for key establishment
  ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
  and SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) for signatures.
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 2026) deprecates quantum-vulnerable public-key
  algorithms (RSA, ECDSA, ECDH) after 2030 and disallows them after 2035.
- The EU [Coordinated Implementation Roadmap](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
  (June 2025) asks Member States to start the transition by the end of 2026 and to move high-risk use cases by the end of 2030.
- Traffic recorded today can be decrypted later once a large quantum computer exists ("harvest now, decrypt later"), so key
  exchange is the first thing to move.

## What is checked

| Id | What | pass | warn | fail |
|---|---|---|---|---|
| `pqc_kex` | TLS key exchange the server picks when a client offers ML-KEM first (as current browsers do) | an ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, or pure ML-KEM) | TLS 1.3 with classical X25519/ECDHE only, or the pre-standard X25519Kyber768Draft00 (medium) | no TLS 1.3, so no post-quantum key exchange is possible (high) |
| `pqc_cert` | signature and public-key algorithm, key size and expiry of every certificate the server sent | ML-DSA or SLH-DSA chain | RSA 2048+ or ECDSA P-256+ with SHA-2: fine today, quantum-vulnerable (low) | SHA-1/MD5 signature, RSA below 2048 or ECDSA below 256 bits (high) |
| `pqc_ssh` | key exchange list of an SSH server, only with `--ssh HOST` (CLI) | mlkem768x25519-sha256 or sntrup761x25519-sha512 offered | classical only (medium) | |

PQC readiness score: weighted like the main score (pass 1, warn 0.5, fail 0) with `pqc_kex` 3, `pqc_cert` 1 and `pqc_ssh` 1
(when checked), mapped to A to E with the same thresholds. A site with hybrid ML-KEM and a normal ECDSA certificate gets 88 (B);
TLS 1.3 without ML-KEM gets 50 (D). Public websites cannot reach 100 today because browsers do not yet accept post-quantum
certificates; that is stated in the finding and is not counted as a failure.

## How it stays passive

- Key exchange: one TLS ClientHello offering the ML-KEM groups first and an empty key_share list. A TLS 1.3 server answers
  with a HelloRetryRequest that names the group it picked; a TLS 1.2-only server answers with a TLS 1.2 ServerHello. The
  connection is closed right after that first reply: no key is exchanged and no application data is sent. Works on every
  supported Node version, because the ClientHello is built by the tool and does not depend on the local OpenSSL.
- Certificates: taken from the TLS handshake the check already makes; parsed with a small DER reader.
- SSH: opt-in, CLI only, port 22 of one host that must be the checked domain or one of its subdomains and resolve to a public
  address. The tool sends its version line and reads the server's KEXINIT list, then closes. No login, no key exchange.
- Same address rules as every other check: private, loopback and internal targets are refused.

## Output

- JSON: `pqc` (before `findings`) with `score`, `grade`, `keyExchange`, `certificates`, `leaf`, `ssh`, `summary`,
  `findings` (same format as all other findings), `note` and `references`; plus `summary.pqc` with score and grade.
  PQC findings are not part of `findings`, `summary` counts, `topIssues`, the main score or the exit code.
- CLI: the PQC block is printed first, then the existing lines unchanged.
- Owner report (md, html) and web UI: a "Post-quantum readiness (PQC)" section comes first. Titles in all 26 languages.

Example (real runs, 6 December 2026):

```
cloudflare.com  PQC readiness 88/100, grade B
  WARN low      pqc     pqc_cert  ECDSA P-256, ecdsa-with-SHA256
  PASS info     pqc     pqc_kex   TLSv1.3 X25519MLKEM768

github.com  PQC readiness 50/100, grade D
  WARN medium   pqc     pqc_kex   TLSv1.3 x25519
  WARN low      pqc     pqc_cert  ECDSA P-256, ecdsa-with-SHA256
```

## Limits

- The check sees one host on port 443 from outside. Internal services, VPNs, mail servers, APIs on other hosts, code signing
  and stored data are out of scope; a cryptographic inventory needs a permission-based assessment.
- A server can support ML-KEM but prefer a classical group; the check reports what the server picks when a client offers
  ML-KEM first, which is what browsers experience.
