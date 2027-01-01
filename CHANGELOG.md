# Changelog

All notable changes to this package are documented in this file.
The format follows Keep a Changelog, and versions follow semantic versioning.

## [Unreleased]

- **Honest-limit lane (crypto audit, SSRF pinning, revocation).**
  New `pin_resolved_url` / `resolved_ip_is_public` /
  `canonical_ip_literal`: resolve-then-connect-to-IP-literal
  pinning with an all-or-nothing DNS answer (mixed
  public+private, metadata, CGNAT, documentation, and
  mapped/6to4/Teredo/NAT64 translation forms refused; IP-literal
  hosts must resolve to themselves; SNI/Host preserved), closing
  the DNS-rebinding/TOCTOU gap `url_is_public` alone left open.
  New persistent CRL-style `RevocationList` with HMAC-wrapped
  `serialize`/`parse_revocation_list_min_issued` (rollback
  watermark), freshness window, prune-only-expired, and
  fail-closed `verify_session_keys_revocation_list` (stale or
  malformed list refuses every session). Crypto audit:
  `scrypt_password_grade`/`pbkdf2_password_grade` OWASP-floor
  wrappers beside `argon2id_password_grade`, scrypt default
  raised to the OWASP equivalent n=131072 (legacy n=32768 hashes
  still verify, flagged for rehash), and `random_bytes_checked`
  (exact-length, degenerate tripwire) now mints salts and
  session/CSRF entropy. Restored W28 KDF surface the hardening
  snapshot had reverted (Result-returning `hash_password*`,
  `argon2id_password_grade`, five-row OWASP predicate,
  reservation salt/tag validation, keyed-limiter sweep/reset)
  while keeping the branch's `str_of` Result,
  `html_escape_attr_unquoted`, byte-wise percent checks, split
  heavy tests, and pinned CI on Blood 0.0.29.

## [0.4.1] - 2027-01-01

### Changed

- Workspace toolchain pin moved from Blood 0.0.28 to Blood 0.0.29; package patch version bumped for the 0.0.29 retest. SHA256SUMS regenerated (workflow file excluded; it is landed separately).

## [0.4.0] - 2027-01-01

- **W28 KDF-06/15/18/19.** New
  `argon2id_password_grade(password, salt, time_cost,
  memory_kib, out_len)`: password-grade Argon2id with the OWASP
  (m, t) floor enforced before any work (one of the five rows,
  no interpolation), lanes locked to 1, salt 16–64 bytes, tag
  32–64 bytes, password 1–1024 bytes; below-floor or
  out-of-range parameters are an `Err`, never a weak tag. Raw
  `argon2`/`argon2id` remain primitive-grade for RFC vectors.
  `verify_login` dummy work now uses a fixed constant input,
  never a slice of the caller's password, so a multibyte
  character straddling the 1024-byte cap cannot split and dummy
  work is identical for every password length. The capped
  `KeyedRateLimiter` sweeps fully-refilled buckets when
  `max_keys` is full (partially refilled buckets are never
  evicted, so no tokens are minted) and a new key's
  `retry_after_ms` reports the finite wait until the earliest
  bucket sweeps (0 when one already can). New
  `KeyedRateLimiter.reset(key) -> bool` drops a key's bucket
  explicitly after a successful login; unknown/invalid keys
  return false, and callers must never reset on failure.
  67 tests declared in source (65 in `tests.blood` + 2 in
  `fuzz_tests.blood`); no passed count is claimed here
  (`passed_substantive`/official remains null until a public CI
  tuple on a named SHA exists).

- **Breaking (W28 KDF tickets).** Public `blake2b` data is capped
  at 1 MiB (`MAX_BLAKE2B_DATA_BYTES`): `blake2b` returns `Err`
  before any work above the cap and `blake2b_512` returns empty
  (fail-closed); callers hashing more than 1 MiB must chunk or
  use a streaming hash (Argon2 internals are unaffected).
  `hash_password` / `hash_password_argon2id` /
  `hash_password_scrypt` / `hash_password_pbkdf2` now return
  `Result<str, str>`: empty/over-cap passwords and KDF failure
  are an `Err` the caller must handle, never an empty-string
  sentinel that could be stored silently. `kdf_reservation_kib`
  validates Argon2id/scrypt salt and tag exactly as verify does,
  so a damaged encoding with large claimed parameters reserves
  only the dummy slot. Argon2id strength is one predicate over
  the five OWASP rows, shared by verify, reservation, and
  `password_needs_rehash`, so no accepted row (e.g. m=47104, t=1)
  is flagged for a downgrading rehash. `verify_login` dummy work
  is documented as coarse equalization (legacy top-up can
  overshoot; non-default Argon2id parameters are not
  normalized), and the quick start/example use `verify_login`;
  `verify_password` is labelled not-for-login. Test declaration
  count superseded by the KDF-06/15/18/19 entry above; no
  passed count is claimed here (`passed_substantive`/official
  remains null until a public CI tuple on a named SHA exists).

- **Audit hardening.** Session data is capped at 1900 bytes so a
  maximum-size signed session value always fits the 4096-byte
  cookie budget verification enforces, and creation refuses any
  value over that budget. Password verification wipes decoded
  salt material on every early-return path. Direct KDF entry
  points (`blake2b`, `argon2`, `scrypt`, `pbkdf2_sha256`)
  validate parameters before any work, and `valid_url` accepts
  `http://localhost:8080` while `url_is_public` still refuses
  it for server-side fetches.

- **Breaking (differential-review security closure).** Passwords
  are capped at 1024 bytes: empty/over-cap passwords are refused
  (see the W28 entry above for the current `Result` surface) and
  never verify (never truncated); `password_needs_rehash`
  mirrors verify's caps so over-cap encodings are not reported
  current. New `verify_login` (dummy Argon2id work for
  unknown/damaged/hostile stored hashes, top-up after failed
  legacy verification), `dummy_encoded_hash`,
  `kdf_reservation_kib`, and `KdfLimiter` concurrency accounting.
  Session rotation preserves issued-at and caps expiry at
  issued-at + 30 days (absolute lifetime); new
  `verify_session_keys_revoked` denylist hook; degenerate
  (all-same/short-period) keys and entropy are refused. CSRF now
  requires a canonical 43-86 char session id and double-submit
  requires canonical base64url 32-64 byte non-degenerate tokens
  on both sides. Cookie parser tolerates tab/non-ASCII sibling
  cookies (target pair stays strict, CR/LF still refused) and
  cookie Path refuses percent-encoded dot/slash/backslash. CSP
  refuses `'none'` combined with other sources and
  `try_set_strict` compares keywords case-insensitively, refuses
  bare schemes/wildcard hosts, and guards worker/frame/child/
  object/base-uri/form-action/connect directives. `url_is_public`
  refuses IPv4-compatible, Teredo, ORCHID, benchmarking,
  discard, SRv6, and site-local IPv6 forms; new
  `safe_redirect_path` and `url_origin_allowed`. Username must
  start/end alphanumeric without consecutive dots;
  `valid_password` counts characters (12-128, all-whitespace
  refused). Audit redaction covers JSON-style quoted keys and
  tab separators, redacts every field, and caps field work
  before redaction. New `KeyedRateLimiter` and
  `RateLimiter.retry_after_ms`. Wipe helpers black-box a content
  checksum. Test declaration count superseded by the W28 entry
  above; no passed count is claimed here
  (`passed_substantive`/official remains null until a public CI
  tuple on a named SHA exists).

- **Breaking (P2 security): decoder, cookie, CSP, URL/email,
  header, fetch-metadata, and audit hardening.**
  Hex/base64/base64url decoders are input-capped before
  allocation (`*_capped` variants take a tighter bound) and
  empty input is an `Err` in all three. The cookie builder
  validates Domain/Path semantics, enforces `__Host-`/`__Secure-`
  prefix rules case-insensitively, caps the total header at
  4096 bytes, supports Partitioned (CHIPS), refuses a session
  `Max-Age` of 0, and gains symmetric `clear_cookie_header`
  (new `partitioned` field on `CookieOptions`); the parser
  ignores broken sibling cookies but refuses a duplicate or
  non-canonical target pair. CSP refuses an empty value for
  source-list directives, gains elem/attr and reporting
  directives, `try_set_strict`, `build_checked`, and a total
  header budget, and `Csp.set` now returns whether the value
  was accepted. `valid_url` is a structured parse (host labels,
  canonical IPv4/IPv6, port range, percent-encoding) with new
  `url_host`/`url_host_allowed`/`url_is_public`/`valid_origin`;
  `valid_email` requires a dot-atom local part and an
  alphabetic/punycode TLD (ASCII only). New
  `valid_header_name`/`header_line` and `security_headers_for`
  context variants (the `security_headers()` default is
  unchanged byte-for-byte). New `fetch_metadata_decision`
  resource-isolation helper. Audit events carry a monotonic
  sequence number and a SHA-256 hash chain, detail is passed
  through best-effort `redact_secrets`, and `AuditLog.record`
  returns `Result`, refusing a zero/far-future `at_unix`.

- **Breaking (P1 security): raw KDF and rate-limiter validation.**
  `blake2b` (out_len 1..64), `argon2`/`argon2id`/`argon2id_keyed`,
  `scrypt`, and `pbkdf2_sha256` now return `Result` and validate
  every parameter against the verification caps (plus output/input
  length caps and work budgets) before any allocation: no empty-key
  error signal, no clamped Argon2 memory, no non-power-of-two
  scrypt output, no zero-iteration PBKDF2. `RateLimiter.new`
  returns `Result` and refuses NaN/inf/negative/zero/over-ceiling
  capacity or refill. Audit log fields are length-capped with
  truncation markers, retained events are ring-capped at 1024,
  detail is quoted, and `sanitize_log_field` also escapes Unicode
  line separators, C1 controls, bidi controls, zero-width
  characters, the BOM, and double quotes.

- Unified crypto primitives: SHA-256, HMAC-SHA256, constant-time
  comparison, and operating-system randomness now have the one
  canonical implementation in `primitives.blood` (standard
  library); the hand-rolled SHA-256/HMAC/compare and the
  `std.rand`-based random source are removed, PBKDF2 is built on
  the canonical HMAC. CSP overrides validate directive and value
  (`Csp.try_set`, fail-closed), audit fields are escaped against
  log forging, header values are validated, and negative vectors
  (every flip/truncation of session and CSRF values, CSP/audit
  injection, malformed encodings) are in the test suite.

- PHC password encodings parse strictly: arbitrary prefixes,
  duplicate/unknown/absent/reordered parameters, and
  non-canonical base64 are refused; `verify_password` enforces a
  strength floor (Argon2id OWASP parameters, scrypt n>=32768 r>=8,
  PBKDF2-HMAC-SHA256 >=600000 iterations, >=32-byte tags) and
  `password_needs_rehash` fails loud on any malformed encoding.

- **Breaking: canonical session/CSRF primitives.** The ad-hoc
  `session_issue`/`session_verify`/`session_rotate`, deterministic
  `csrf_token`/`csrf_verify`, and sanitizing `session_cookie` are
  replaced by the canonical v1 format and API documented in the
  README (`create_session`, `verify_session`, `verify_session_keys`,
  `rotate_session`, `csrf_token`, `verify_csrf`,
  `verify_double_submit`, strict cookie helpers): cookie-name-bound
  domain-separated HMAC, 32-byte minimum keys, entropy and TTL
  bounds, strict base64url. Values minted by earlier versions do
  not verify; users sign in again and CSRF tokens are re-issued.
  `b64url_decode` is now strict (padding and non-canonical forms
  refused) and `random_token` clamps to 32-64 bytes. Golden vectors
  in the test suite pin the wire format.

- Library shape for registry listing (bloodbank): removed `entry` from the
  library manifest, declared `caps: []` (smallest true set; see manifest),
  moved the example program to the `examples/` workspace member, and pinned
  the toolchain in `workspace.blood`.

- Tested with Blood 0.0.28.

## [0.3.0] - 2026-12-31


### Added

- `wipe_bytes` and internal zeroization of KDF working memory
  (Argon2 memory/scratch, scrypt ROMix buffers), derived keys,
  and the package's own password copies (best effort; see
  README honest limits).
- Header/log injection flattening for session cookies, CSP
  directives/values, and audit-log fields.

### Changed

- BLAKE2b compression and the Argon2 Blamka round now run on
  unrolled locals instead of indexed vectors: BLAKE2b roughly
  225 -> 500 MB/s on the build machine (within ~5% of OpenSSL),
  Argon2id at default parameters about 0.072 -> 0.062 s CPU
  including the new memory wipe. SHA-256/PBKDF2 measured
  against Python hashlib/OpenSSL in the README (scalar code;
  no SHA-NI intrinsic exists in Blood).
- Verification DoS caps tightened: scrypt requires power-of-two
  `n` and `128 * n * r * p <= 256 MiB` (previously individually
  capped parameters could combine into gigabytes), PBKDF2 is
  capped at 2,000,000 iterations, encoded hashes over 1024
  characters and short salts/tags are rejected.


## [0.2.0] - 2026-12-31


### Added

- Argon2id password hashing (RFC 9106) with BLAKE2b (RFC 7693),
  verified against all three RFC 9106 section 5 test vectors.
- PHC-encoded Argon2id hashes at OWASP parameters
  (`m=19456 KiB, t=2, p=1`) as the preferred `hash_password`
  output, with `password_needs_rehash` upgrade detection.

### Changed

- `hash_password` now produces Argon2id; the previous scrypt
  output moved to `hash_password_scrypt`. Stored scrypt and
  PBKDF2 hashes still verify and are flagged for rehash.


## [0.1.0] - 2026-12-31


### Added

- Password hashing with encoded parameters and upgrade detection.
- Hashing, message authentication, and constant-time comparison.
- Signed session tokens with expiry and secret rotation.
- CSRF tokens, token-bucket rate limiting, strict input validation, output encoding, security headers, and audit events.

Tested with Blood toolchain 0.0.28.
