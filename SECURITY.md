# Security Policy — blood-security

## Status

blood-security is **unaudited**. SHA-256, HMAC-SHA256,
constant-time comparison, and operating-system randomness come
from the one canonical implementation in `primitives.blood` (the
standard library's); BLAKE2b (RFC 7693), scrypt (RFC 7914), and
Argon2 (RFC 9106) are implemented in pure Blood from their specs,
PBKDF2 (RFC 8018) is built on the canonical HMAC, and everything
is verified against published test vectors and negative vectors.
Passing test vectors proves the math matches the spec; it does not
prove the absence of side channels, misuse resistance in every
deployment, or fitness for a specific regulated use. Do not treat
this package as a substitute for an independent security audit.

## Threat model

In scope — defenses this package provides:

- **Offline password cracking** after a database leak: Argon2id
  (RFC 9106 algorithm) at OWASP minimum parameters (`m=19456 KiB, t=2, p=1`; not the heavier RFC 9106 recommended profiles) by
  default, per-password 16-byte OS salt, PHC-encoded parameters
  with upgrade detection (`password_needs_rehash`).
  `argon2id_password_grade` enforces the OWASP (m, t) floor
  before any work for direct password-grade derivation (lanes
  locked to 1, salt 16–64 bytes, tag 32–64 bytes, password
  1–1024 bytes; below-floor is an `Err`); the raw
  `argon2`/`argon2id` primitives stay primitive-grade and are
  not a password-storage API. `scrypt_password_grade`
  (n >= 131072, r >= 8) and `pbkdf2_password_grade`
  (>= 600000 iterations) enforce the same OWASP floors for the
  legacy KDFs, and new scrypt hashes use n=131072. Stored scrypt
  (legacy n=32768 included) and PBKDF2-HMAC-SHA256 hashes still
  verify and are flagged for rehash to Argon2id at next login.
- **Timing attacks** on token, signature, CSRF, and password-hash
  comparison: every secret comparison goes through the one
  constant-time comparison in `primitives.blood`.
- **Token forgery and tampering**: canonical v1 session values with
  cookie-name-bound, domain-separated HMAC-SHA256; any modification,
  wrong key, wrong cookie name, or expiry is rejected, and the MAC
  is checked in constant time before any payload field is trusted.
- **Session fixation / long-lived tokens**: mandatory expiry,
  32-byte minimum keys (degenerate/periodic key or entropy material
  refused), bounded entropy/TTL, key rotation across up to eight
  keys, and re-issue with a fresh session id on rotation. Rotation
  preserves the original issued-at and caps expiry at issued-at +
  30 days, so refreshing cannot extend a session's absolute
  lifetime. Values are stateless: revocation is the persistent
  CRL-style `RevocationList` (logout, password change,
  compromise) — HMAC-wrapped serialization for storage, a
  freshness window, a rollback watermark
  (`parse_revocation_list_min_issued`), prune-only-expired
  entries, and fail-closed verification
  (`verify_session_keys_revocation_list` refuses every session
  when the list is stale or malformed), without which a value
  stays valid until expiry. The bare
  `verify_session_keys_revoked` denylist remains for callers
  assembling their own list.
- **CSRF**: synchronizer token bound to the session id via
  domain-separated HMAC with its own expiry, verified in constant
  time with a plain-bool result, plus a double-submit comparison.
  `fetch_metadata_decision` adds a resource-isolation second
  layer (cross-site and same-site state-changing requests are
  denied; absent, duplicate, or unrecognised Fetch Metadata
  headers are Unknown and must fall back to the token, never to
  Allow), and `valid_origin` exact-matches an Origin allowlist
  for API routes.
- **Account enumeration / KDF denial of service**: `verify_login`
  runs one Argon2id-default dummy KDF when the account is unknown
  or the stored hash is damaged/hostile/out-of-policy, and tops up
  failed legacy verifications. This is coarse equalization, not a
  timing guarantee: legacy top-up runs on top of the legacy work
  and can overshoot the dummy baseline, and a stored Argon2id hash
  at non-default parameters runs its own work unnormalized, so
  timing can still distinguish algorithm/parameter classes (the
  caller still owes a generic response and existence-blind rate
  limiting). Dummy work uses a fixed constant input, never a
  slice of the caller's password, so over-cap and multibyte
  passwords get the same dummy unit and nothing is truncated
  into a match. `verify_password` runs no dummy work and must not be
  used on a login path. `KdfLimiter` with
  `kdf_reservation_kib` bounds concurrent KDF memory; queueing and
  the Busy response belong to the caller's server. Passwords are
  capped at 1024 bytes, empty/over-cap refused before any KDF work
  and never truncated.
- **Credential stuffing / brute force**: token-bucket rate limiter,
  including a capped per-key limiter and `retry_after_ms` (deploy
  it per account and per IP; the package provides the mechanism,
  placement is yours). At the key cap only fully-refilled
  buckets sweep, so rotating keys cannot lock out new keys
  forever and eviction never mints tokens; a new key's
  `retry_after_ms` is the finite wait until the earliest bucket
  sweeps. `reset(key)` drops a bucket only as an explicit
  caller action after a successful login (unknown/invalid keys
  return false; resetting on failure would erase the throttle
  an attacker just earned). Construction validates the
  config: NaN, infinite, negative, zero, or over-ceiling capacity
  or refill is refused, so a misparsed config cannot silently
  disable the limiter or lock it shut; a backwards clock grants
  no tokens.
- **XSS and clickjacking surface**: HTML escaping, strict CSP
  (`default-src 'none'`), `X-Frame-Options: DENY`,
  `frame-ancestors 'none'`, nosniff, no-referrer, Permissions-Policy,
  COOP/COEP/CORP, HSTS with preload, `Cache-Control: no-store`.
- **Weak randomness**: OS randomness only, fail-closed. An OS error
  propagates; there is no PRNG fallback anywhere in this package.
  Salts and session/CSRF entropy are minted through
  `random_bytes_checked` (exact length, degenerate-output
  tripwire), so a short or stuck read is refused, never minted
  into a secret.
- **Hostile stored data**: encoded password hashes with absurd
  parameters are rejected before any KDF work (DoS guard; for
  Argon2id the caps are `m <= 262144 KiB`, `t <= 10`, `p <= 16`,
  `m * t <= 1048576`, version 19 only; for scrypt, `n` must be a
  power of two and `128 * n * r * p <= 256 MiB`; PBKDF2 is
  capped at 2,000,000 iterations; encoded strings over 1024
  characters are rejected). The direct `argon2`/`scrypt`/
  `pbkdf2_sha256`/`blake2b` primitives enforce the same caps and
  return `Err` on invalid parameters before any allocation;
  validation helpers are fail-closed with length caps.
- **Memory wiping (best effort)**: heap buffers this package
  owns — Argon2 memory/scratch, scrypt ROMix buffers, derived
  keys, its own password copies — are zeroized before being
  dropped, and `wipe_bytes` is exposed for caller buffers.
  Caller copies, the original password string, registers, stack
  slots, and swapped pages are outside its reach.
- **Header/log injection**: cookie names/values that could inject
  attributes or split the header are refused outright, as are
  semantically invalid Domain/Path attributes, case-variant
  `__Host-`/`__Secure-` prefixes that miss the prefix rules, and
  a Set-Cookie line over the browser size limit; the cookie
  parser refuses a duplicate or non-canonical target pair while
  ignoring broken sibling cookies, so cookie tossing can neither
  shadow the session nor deny its parsing. Header names from
  input must pass `valid_header_name` (RFC 9110 token) before
  `header_line` will emit them. CSP overrides validate the
  directive against an allowlist and the value as a safe header
  value with no `;`, comma, or backslash, refuse an empty value
  for source-list directives and any policy over the header
  budget (`Csp.try_set` fails closed, leaving the stricter value
  in place; `Csp.try_set_strict` also refuses `*`,
  `unsafe-*` sources in any letter case, bare schemes, and
  wildcard hosts on guarded directives; `'none'` combined with
  other sources is refused everywhere); audit-log fields are
  length-capped and escaped so CR/LF, other controls, DEL,
  terminal escapes, Unicode line separators, and bidi controls
  cannot forge log lines or reorder text, the detail field is
  quoted so it cannot spoof following fields, and retained
  events are ring-capped so attacker-controlled fields cannot
  grow memory without bound.
- **Open redirect / SSRF helpers**: `valid_url` is a structured
  parse (host labels, canonical IPv4/IPv6 literals, port
  1-65535, percent-encoding, no userinfo), `url_host_allowed`
  exact-matches a redirect host allowlist over https, and
  `url_is_public` refuses loopback/private/link-local/CGNAT/
  documentation/reserved literal hosts (including IPv4-mapped and
  IPv4-compatible IPv6, Teredo, and ORCHID forms) before a
  server-side fetch; `safe_redirect_path` refuses authority,
  backslash, dot-segment, and percent-encoded separator tricks,
  and `url_origin_allowed` exact-matches scheme/host/port.
  `url_is_public` judges the literal host only; DNS rebinding is
  closed by `pin_resolved_url`: the fetcher resolves the name
  itself, the complete answer must be native public unicast
  (all-or-nothing, translation forms refused), and the
  connection goes to the pinned IP literal with SNI/Host on the
  original name, re-pinning on every redirect. The package has
  no DNS/socket capability, so a fetcher that re-resolves the
  name at connect time reopens the hole.
- **Decoder bounds**: hex/base64/base64url decoding is
  input-capped before allocation (`*_capped` variants take a
  tighter bound) and empty input is an error in all three, so an
  empty salt or tag never decodes successfully.
- **Auditability**: structured audit events with a caller-forwarded
  sink line, a monotonic sequence number, and a SHA-256 hash
  chain over the retained window (`AuditLog.verify_chain`);
  `record` refuses a zero or far-future `at_unix`. The detail
  field passes through best-effort `redact_secrets` (secret-bearing
  keys, Bearer/Basic credentials, JWT shapes, URL userinfo), but
  a bare secret with no key or shape is not recognised: callers
  must still keep secret material out of detail, and pin
  `AuditLog.last_chain` outside the log for tamper evidence
  against a full rewrite.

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
  cryptography and TLS are unaudited. SHA-256, HMAC-SHA256,
  constant-time comparison, and randomness are upstream
  primitives, reached only through `primitives.blood`.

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
- Email the private security contact: anonymous@rebirth666.com

Please include a reproduction, affected version, and impact. We aim
to acknowledge within 72 hours, fix confirmed issues before public
disclosure, and credit reporters who want credit. Please do not
open a public issue for an unpatched vulnerability.

## Supported versions

Pre-1.0: only the latest release receives security fixes. Pin a
version, watch releases, and re-run `blood test --release` after
upgrading.
