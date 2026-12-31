# Security Policy — blood-security

## Status

blood-security is **unaudited**. It implements published algorithms
(FIPS 180-4 SHA-256, RFC 2104 HMAC, RFC 7693 BLAKE2b, RFC 8018
PBKDF2, RFC 7914 scrypt, RFC 9106 Argon2)
in pure Blood and verifies them against published test vectors.
Passing test vectors proves the math matches the spec; it does not
prove the absence of side channels, misuse resistance in every
deployment, or fitness for a specific regulated use. Do not treat
this package as a substitute for an independent security audit.

## Threat model

In scope — defenses this package provides:

- **Offline password cracking** after a database leak: Argon2id
  (RFC 9106) at OWASP parameters (`m=19456 KiB, t=2, p=1`) by
  default, per-password 16-byte OS salt, PHC-encoded parameters
  with upgrade detection (`password_needs_rehash`). Stored scrypt
  and PBKDF2-HMAC-SHA256 hashes still verify and are flagged for
  rehash to Argon2id at next login.
- **Timing attacks** on token, signature, CSRF, and password-hash
  comparison: constant-time compare with no early exit and length
  folded into the accumulator.
- **Token forgery and tampering**: canonical v1 session values with
  cookie-name-bound, domain-separated HMAC-SHA256; any modification,
  wrong key, wrong cookie name, or expiry is rejected, and the MAC
  is checked in constant time before any payload field is trusted.
- **Session fixation / long-lived tokens**: mandatory expiry,
  32-byte minimum keys, bounded entropy/TTL, key rotation across up
  to eight keys, and re-issue with a fresh session id on rotation.
- **CSRF**: synchronizer token bound to the session id via
  domain-separated HMAC with its own expiry, verified in constant
  time with a plain-bool result, plus a double-submit comparison.
- **Credential stuffing / brute force**: token-bucket rate limiter
  (deploy it per account and per IP; the package provides the
  mechanism, placement is yours).
- **XSS and clickjacking surface**: HTML escaping, strict CSP
  (`default-src 'none'`), `X-Frame-Options: DENY`,
  `frame-ancestors 'none'`, nosniff, no-referrer, Permissions-Policy,
  COOP/COEP/CORP, HSTS with preload, `Cache-Control: no-store`.
- **Weak randomness**: OS randomness only, fail-closed. An OS error
  propagates; there is no PRNG fallback anywhere in this package.
- **Hostile stored data**: encoded password hashes with absurd
  parameters are rejected before any KDF work (DoS guard; for
  Argon2id the caps are `m <= 262144 KiB`, `t <= 10`, `p <= 16`,
  `m * t <= 1048576`, version 19 only; for scrypt, `n` must be a
  power of two and `128 * n * r * p <= 256 MiB`; PBKDF2 is
  capped at 2,000,000 iterations; encoded strings over 1024
  characters are rejected);
  validation helpers are fail-closed with length caps.
- **Memory wiping (best effort)**: heap buffers this package
  owns — Argon2 memory/scratch, scrypt ROMix buffers, derived
  keys, its own password copies — are zeroized before being
  dropped, and `wipe_bytes` is exposed for caller buffers.
  Caller copies, the original password string, registers, stack
  slots, and swapped pages are outside its reach.
- **Header/log injection**: cookie names/values that could inject
  attributes or split the header are refused outright; CSP
  directive/value and audit-log fields are flattened of `;`, CR,
  and LF so they cannot inject directives, headers, or forged log
  lines.
- **Auditability**: structured audit events with a caller-forwarded
  sink line; the API takes no secret material as event detail.

Out of scope — your deployment still owns:

- TLS termination and certificate management.
- Secret storage (environment, KMS, vault) and secret rotation
  scheduling.
- Database access control, SQL parameterization, and authorization
  logic (who may do what) — this package authenticates tokens, it
  does not decide permissions.
- Parallel execution of Argon2 lanes (`p > 1` lanes are computed
  sequentially, slice by slice, with identical output; the
  default `p=1` is unaffected), and any memory-wiping guarantee
  beyond the best-effort zeroization above.
- Hardware side channels beyond algorithmic constant-time compare
  (cache, power, speculative execution) and cycle-exact timing.
- Blood language/runtime itself, which is pre-alpha; upstream
  cryptography and TLS are unaudited. This package does not depend
  on upstream crypto primitives.

## Design rules

1. Fail closed: every parser and validator rejects on doubt.
2. No silent fallback: randomness, verification, and parsing errors
   propagate or return rejection — never a weaker path.
3. Constant-time for every secret comparison.
4. Parameters follow OWASP guidance and are encoded in the output
   so they can be raised later without breaking stored hashes.
5. Claims match tests: a feature is documented only when a test in
   this repository proves it.

## Responsible disclosure

Found a vulnerability? Please report it privately first:

- Open a private security advisory on the GitHub repository
  (Security tab → Report a vulnerability), or
- Contact the maintainer through the repository owner profile.

Please include a reproduction, affected version, and impact. We aim
to acknowledge within 72 hours, fix confirmed issues before public
disclosure, and credit reporters who want credit. Please do not
open a public issue for an unpatched vulnerability.

## Supported versions

Pre-1.0: only the latest release receives security fixes. Pin a
version, watch releases, and re-run `blood test --release` after
upgrading.
