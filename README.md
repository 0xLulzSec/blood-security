# blood-security

🩸 The security layer for Blood Lang applications.

Pure Blood. No FFI. SHA-256, HMAC-SHA256, constant-time comparison, and operating-system randomness come from the one canonical implementation in `primitives.blood` (the standard library's); Argon2, BLAKE2b, and scrypt are implemented from their public specifications. Everything is verified against published test vectors and negative vectors.

**Vision:** the most secure application stack we can prove — every claim in this README is backed by a test in this repository. Where a stronger option exists that we have not proven yet, we say so plainly (see [Honest limits](#honest-limits)).

## What's inside

| Area | What you get | Standard |
|---|---|---|
| Password hashing | **Argon2id** `m=19456 KiB, t=2, p=1`, 16-byte OS salt, 32-byte tag, PHC encoded format with parameter upgrade detection; `argon2id_password_grade` enforces the OWASP (m, t) floor before any work (lanes locked to 1, salt 16–64 B, tag 32–64 B, password 1–1024 B; below-floor is `Err`) while raw `argon2`/`argon2id` stay primitive-grade for RFC vectors | RFC 9106 algorithm at OWASP **minimum** parameters (not the heavier RFC 9106 recommended profiles) |
| Password hashing (legacy verify) | scrypt new hashes at the OWASP equivalent `n=131072, r=8, p=1` (128 MiB; `scrypt_password_grade` enforces that floor, verify still accepts legacy `n=32768` hashes for migration, flagged for rehash); PBKDF2-HMAC-SHA256, 600,000 iterations (OWASP; `pbkdf2_password_grade` enforces the floor) — both still verify, flagged for rehash to Argon2id | RFC 7914 / RFC 8018 |
| Hashing / MAC | SHA-256, HMAC-SHA256, BLAKE2b (variable output, `out_len` 1..64 guarded with `Result`) | FIPS 180-4, RFC 2104, RFC 7693 |
| Constant-time compare | All token/signature/password comparisons, via the one implementation in `primitives.blood` | Standard-library comparison |
| Memory wiping | `wipe_bytes` plus internal zeroization of KDF memory, derived keys, and password copies | Best effort; see limits |
| Secure random | OS randomness via the Blood `Random` service, fail-closed; `random_bytes_checked` (1–1024 B, exact length, degenerate-output tripwire) mints salts/session/CSRF entropy so a short read never silently weakens a secret | No weak fallback, ever |
| CSRF | Synchronizer token bound to session id via HMAC, own expiry, plus double-submit compare | Constant-time verify, plain-bool result |
| Sessions | Canonical v1 signed values: cookie-name-bound HMAC, expiry, key rotation + re-issue | Golden vectors, tamper + expiry tested |
| Rate limiting | Token bucket with injectable clock, `retry_after_ms`, and a capped `KeyedRateLimiter` (per account/IP; at `max_keys` only fully-refilled buckets sweep — a partially refilled bucket is never evicted, so no tokens are minted — and a new key's `retry_after_ms` is the finite wait until the earliest bucket sweeps, 0 when one already can; `reset(key) -> bool` drops a key's bucket explicitly after a successful login, unknown/invalid keys return false, and callers must never reset on failure); NaN/inf/negative/zero config refused at construction | Burst, refill, invalid-config, keyed isolation, expiry sweep, reset, and clock-rollback tested |
| Login KDF work | `verify_login` runs one Argon2id-default dummy KDF (fixed constant input, never a slice of the caller's password) for unknown/damaged/hostile stored hashes and tops up failed legacy verifications — coarse equalization only, not a timing guarantee: legacy top-up can overshoot the dummy baseline and non-default Argon2id parameters run unnormalized, so timing can still distinguish algorithm/parameter classes; `KdfLimiter` + `kdf_reservation_kib` bound concurrent KDF memory (queueing/Busy response is the caller's server) | Dummy, reservation, and limiter accounting tested |
| Input validation | Strict email (dot-atom local part, alphabetic/punycode TLD, ASCII only) / structured URL parse (host labels, canonical IPv4/IPv6, port 1–65535, percent-encoding) with `url_host_allowed` for redirects, `url_is_public` for the literal host, and `pin_resolved_url` for server-side fetches (resolve-then-connect to a validated IP literal, all-or-nothing DNS answer, SNI/Host preserved — anti DNS-rebinding/TOCTOU) / username / password policy | Fail-closed, length caps |
| Encodings | Strict canonical hex/base64/base64url decoders, input-capped (`*_capped` variants for a tighter bound), empty input refused | No unbounded allocation, no empty salt/tag |
| Fetch metadata | `fetch_metadata_decision` resource-isolation check (Allow/Deny/Unknown) plus `valid_origin` exact-match allowlist, as a second CSRF layer behind token + SameSite | Unknown falls back to the token, never Allow |
| Output encoding | HTML escape for text/quoted attributes, `html_escape_attr_unquoted` for unquoted attributes (also encodes space/`=`/`/`/backtick) | `& < > " '` plus unquoted delimiters |
| Security headers | CSP strict (`default-src 'none'`), HSTS preload, nosniff, frame deny, no-referrer, Permissions-Policy, COOP/COEP/CORP, no-store; CSP overrides are validated (`Csp.try_set`/`try_set_strict` refuse unknown directives, unsafe or empty-where-forbidden values, and policies over the header budget, leaving the stricter value in place; `Csp.set` reports refusal); `valid_header_name`/`header_line` for names from input; `security_headers_for` context variants (https/dev-http/embeddable/static, unknown context = strict default) | One call, fail-closed overrides |
| Cookies | Strict cookie header builder/parser: semantic Domain/Path validation, case-insensitive `__Host-`/`__Secure-` prefix rules, Partitioned (CHIPS), 4096-byte total cap, symmetric `clear_cookie_header`; parser refuses a duplicate or non-canonical target pair but ignores broken sibling cookies | Fail-closed, injection rejected, no cookie-tossing DoS |
| Audit | Structured audit event log with caller-forwarded sink line; fields are length-capped and escaped (`sanitize_log_field`, incl. Unicode separators and bidi controls), detail is quoted and passed through `redact_secrets`, retained events are ring-capped, and each event carries a monotonic sequence number plus a SHA-256 hash chain (`AuditLog.verify_chain`); `record` returns `Result` and refuses a zero/far-future `at_unix` | Redaction is a best-effort safety net — callers must still keep secrets out of detail |

## Install

No release tag exists yet for this package (local development version 0.4.0), so there is no pinned `blood pkg add github:…@vX.Y.Z` install to copy today. Clone the repository next to your project and vendor it as a path dependency in `package.blood`:

```blood
Dep { name: "blood_security", source: .Path { path: "../blood-security" }, caps: [.Random] }
```

Path dependencies must be workspace members: put a `workspace.blood`
at the common ancestor of your project and the clone, declaring both
(a bare `../blood-security` path dependency without it is refused by the
toolchain):

```blood
Workspace {
    members: ["app", "blood-security"]
    toolchain: "0.0.28"
}
```

That is, `app/` (your project; replace `app` with its directory name)
sits next to `blood-security/` under that ancestor, and the `Dep` above goes in
`app/package.blood`. If your layout differs, adjust the member names
and the `Dep` path together so both still resolve to workspace members.

Grant the `Random` capability on the dependency edge; salts and tokens come from operating-system randomness, fail-closed.

## Quick start

```blood
namespace my_app

pub fn main() needs { std.sys.Stdio, std.sys.Random } fails { std.sys.IoError, std.os.Errno } {
    // Hash a password (Argon2id, OWASP minimum parameters, PHC format).
    // Empty/over-cap passwords are an Err, never a stored "".
    let hashed = blood_security.hash_password("correct horse battery staple")?
    if hashed is .Err(msg) { std.sys.Stdio.write_out("hash error: ${msg}\n")?; return }
    let encoded = match hashed { .Ok(v) => v, .Err(_) => "" }
    // Login path: verify_login (dummy work for unknown accounts).
    // verify_password is raw verification only -- not for login.
    let ok = blood_security.verify_login("correct horse battery staple", encoded)
    // After a successful login, upgrade stored hashes when this is true
    // (older algorithm, older version, or weaker parameters).
    let upgrade = blood_security.password_needs_rehash(encoded)

    // Canonical v1 session value with expiry (key: 32+ bytes)
    let secret = blood_security.bytes_of("load-this-from-your-secret-store-0123456789")
    let session = blood_security.create_session_random(secret, "__Host-session", "user:42", "", 1735689600, 3600)?

    // Strict security headers for every response
    let headers = blood_security.security_headers()

    std.sys.Stdio.write_out("ok=${ok} upgrade=${upgrade}\n")?
}
```

## Canonical session and CSRF format (v1)

Session and CSRF values use one wire format, shared byte for byte
across the stack. Golden vectors in the test suite pin it: a value
minted by any conforming implementation verifies in every other,
and the deterministic minting functions (`create_session`,
`csrf_token`) produce identical strings from identical inputs.

- **Session value:** `v1.<base64url payload>.<base64url MAC>`. The
  payload is six newline-separated fields: `1`, issued-at,
  expires-at, session id, base64url(subject), base64url(data).
  `MAC = HMAC-SHA256(key, "bloodstack/session/v1\n" + cookie-name
  + "\n" + payload-base64url)`, so a value minted for one cookie
  cannot be replayed as another. The payload is readable by the
  client; keep secrets out of `data`.
- **CSRF token:** `v1.<expires-at>.<base64url random>.<base64url
  MAC>`, with `MAC = HMAC-SHA256(key, "bloodstack/csrf/v1\n" +
  session-id + "\n" + expires-at + "\n" + random-base64url)`.
  Rotating the session id on sign-in invalidates earlier tokens.
  Send the token in a form field or a custom header, never a URL.
- **Bounds:** keys 32–512 bytes; entropy 32–64 bytes of operating-
  system randomness; session TTL 60–2,592,000 seconds; CSRF TTL
  60–86,400 seconds; subject 1–255 bytes, data at most 2,048
  bytes, neither containing control characters.
- **Verification:** strict base64url (no padding, canonical
  trailing bits), MAC compared in constant time before any payload
  field is trusted, canonical integer fields, issue-time and
  expiry checks, and plain-`bool` CSRF results so callers cannot
  build an error oracle. Every parse failure fails closed.
- **API:** `create_session` / `create_session_random`,
  `verify_session`, `verify_session_keys` (every key tried, so
  timing does not reveal which matched), `rotate_session`
  (verify, then re-issue under the newest key with a fresh session
  id), `csrf_token` / `csrf_token_random`, `verify_csrf`,
  `verify_double_submit`, the persistent CRL-style `RevocationList` (`revoke`/`prune`/`serialize`/`parse_revocation_list_min_issued`/`verify_session_keys_revocation_list` — HMAC-wrapped for storage, freshness window, rollback watermark, stale/malformed list refuses every session), and strict cookie helpers
  (`cookie_header`, `session_cookie_header`,
  `clear_session_cookie_header`, `clear_cookie_header`,
  `cookie_value`) with `__Host-`
  prefix rules and duplicate-cookie refusal. Session cookies are
  always `Secure; HttpOnly; SameSite=Lax; Path=/` by default.

## Proven by tests

`blood test` — **82 tests declared in source**
(80 in `tests.blood` + 2 in `fuzz_tests.blood`, Blood 0.0.29);
no official passed count is claimed here
(`passed_substantive`/official remains null until a public CI
tuple on a named SHA exists):

- SHA-256 against FIPS 180-4 vectors (empty, `abc`, multi-block)
- HMAC-SHA256 against RFC 4231 test case 1
- PBKDF2-HMAC-SHA256 against published vectors (1 and 4096 iterations)
- scrypt against the RFC 7914 test vector
- BLAKE2b against published vectors (empty, `abc`, 32-byte output)
- Argon2d, Argon2i, and Argon2id against all three RFC 9106 section 5 test vectors (secret key and associated data included)
- A PHC-encoded Argon2id hash produced outside this package verifies here; wrong password rejected
- Password hash → verify → wrong-password rejection for Argon2id (preferred), scrypt, and PBKDF2; parameter-upgrade detection; hostile parameter rejection (DoS guard on encoded hashes, including Argon2 memory/pass/lane caps)
- KDF budget boundaries at every verification cap and deterministic encoded-hash parser fuzz (`fuzz_tests.blood`): mutated encodings verify as false, hostile parameters are rejected before KDF work
- Canonical session/CSRF golden vectors (pinned wire strings), tamper, wrong-key, wrong-cookie, and expiry rejection; key rotation with re-issue under the newest key
- CSRF synchronizer token: forged value, wrong session, wrong key, and expiry all rejected; double-submit compare
- Rate limiter burst, exhaustion, and refill; NaN/inf/negative/zero/over-ceiling config refused; clock rollback mints no tokens
- Raw KDF parameter validation: `blake2b`/`argon2`/`scrypt`/`pbkdf2_sha256` return `Result` and reject out-of-range, over-cap, non-power-of-two, empty/short-salt, and over-budget parameters before any allocation (RFC vectors still pass)
- Audit log field/event caps with truncation markers, quoted detail, and Unicode separator/bidi escaping
- Validation: script injection, credential-in-URL, and scheme tricks rejected; structured URL host/port/percent-encoding table, redirect allowlist, and private/loopback/link-local fetch refusal in every literal form (incl. IPv4-mapped IPv6); dot-atom email table
- Decoder caps: empty input and over-cap input refused in all three decoders, exact-cap input still decodes
- Cookie builder semantic Domain/Path table, case-insensitive prefix rules, total-length cap, Partitioned, symmetric clear; parser ignores broken sibling cookies but refuses duplicate/non-canonical target pairs
- CSP empty-value rules, elem/attr + reporting directives, strict-mode source refusal, total header budget; header-name/line validation and context header variants with the default set pinned byte-for-byte
- Fetch-metadata decision table (cross-site/same-site state-changing denied, absent/duplicate/unknown headers Unknown) and Origin exact-match allowlist
- Audit sequence/hash-chain verification across ring drops, secret redaction shapes, and `at_unix` range refusal
- Header set completeness, CSP builder override, cookie attributes, audit hook
- Negative vectors: every single-character flip and every proper truncation of a session value and a CSRF token refused, CSP injection (semicolon breakout, header splitting, unknown directives) refused fail-closed, audit-log forging escaped, malformed encodings and parameter-smuggled stored hashes refused
- Differential-review closure: password length cap (empty/over-1024-byte refused, at-cap verifies), `password_needs_rehash` mirroring verify caps, `verify_login` dummy work and `KdfLimiter` accounting, session absolute-lifetime cap on rotation plus revocation denylist and degenerate key/entropy refusal, canonical CSRF session-id and double-submit tokens, cookie sibling tolerance with percent-encoded Path refusal, CSP `'none'`-combined and case-insensitive strict-source refusal, SSRF embedded-IPv4/Teredo/ORCHID literal refusal, `safe_redirect_path`/`url_origin_allowed`, username/password policy edges, audit JSON-style redaction and huge-field caps, keyed rate limiting with `retry_after_ms`
- Long-input vectors (SHA-256 100,000 bytes, BLAKE2b 1,000 bytes, PBKDF2 two-block output), buffer wiping, hostile legacy-parameter rejection (scrypt parameter product, non-power-of-two `n`, PBKDF2 cap), and header/log injection rejection and escaping (cookie, CSP, audit)
- Honest-limit lane negatives: `scrypt_password_grade`/`pbkdf2_password_grade` below-OWASP-floor refusal, `random_bytes_checked` bounds, constant-time compare semantics, SSRF pinning (mixed public+private DNS answer, metadata/CGNAT/documentation, mapped/6to4/NAT64 translation forms, IP-literal mismatch, rebinding re-resolution all refused; native IPv6 pins to the canonical literal with SNI/Host preserved), and persistent revocation (tamper/wrong-key/rollback/stale list fail closed, prune only expired, duplicate list refused)
- W28 KDF-06/15/18/19 negatives (`w28 kdf06/15/18/19`): dummy work on a multibyte password straddling the 1024-byte cap fails closed, `argon2id_password_grade` refuses below-OWASP-floor parameters and out-of-range salt/tag/password lengths, the keyed limiter sweeps only fully-refilled buckets (partial buckets are not evictable) with a finite new-key `retry_after_ms`, and `reset` after success drops exactly that key (unknown/invalid keys return false)

**Pilot numbers, not a benchmark claim.** Measured on the build machine (release binary, best-of-9 CPU time, which understates real verify cost; machine and toolchain are not pinned and no harness or raw data is committed yet — do not size production login capacity from these numbers; the machine has SHA-NI and AVX2, and Python `hashlib` uses OpenSSL with hardware acceleration). SHA-256/HMAC/PBKDF2 run through the standard library implementation in `primitives.blood`, so they are not in this table:

| Workload | blood-security (pure Blood) | Python hashlib (OpenSSL) |
|---|---|---|
| BLAKE2b-512, 20 MB | 0.040 s (~500 MB/s) | 0.038 s (~526 MB/s) |
| Argon2id, default parameters (one hash) | 0.062 s CPU | — (not in hashlib) |
| scrypt, former default n=32768 (one hash; current default n=131072 not re-measured) | 0.129 s CPU | — |

Tune parameters to your hardware; the Argon2id default follows OWASP minimum guidance (scrypt above is below the OWASP equivalent, see the feature table). Building your application with `BLOOD_CPU=native` gave a further small gain on this machine.

## How it compares

Feature coverage against what general-purpose stacks typically ship in their standard security layer. This is a feature checklist, not a security ranking — no stack can honestly claim that without independent audit.

| Capability | blood-security | Typical framework default |
|---|---|---|
| Memory-hard password hashing by default | ✅ Argon2id OWASP minimum params | ⚠️ often bcrypt/PBKDF2, sometimes fast hash |
| Constant-time token compare everywhere | ✅ | ⚠️ varies by helper |
| CSRF double-submit bound to session | ✅ | ✅ usually |
| Session expiry + secret rotation built in | ✅ | ⚠️ rotation often manual |
| COOP + COEP + CORP headers by default | ✅ | ❌ rarely all three |
| CSP `default-src 'none'` strict default | ✅ | ⚠️ usually permissive starter |
| Rate limiter in the same package | ✅ | ❌ separate package |
| Audit log hook in the same package | ✅ | ❌ separate package |
| Fail-closed OS randomness | ✅ | ✅ usually |
| Independent security audit | ❌ not yet | ✅ major frameworks |

## Honest limits

- **Not audited.** This code has not had an independent security audit. It is not a substitute for one. See [SECURITY.md](SECURITY.md).
- **Argon2id lanes run sequentially.** With `p > 1` the lanes are computed slice by slice on one thread; the result is identical, the wall-clock benefit of parallel lanes is not there. The default `p=1` is unaffected.
- **Memory wiping is best effort.** The package zeroizes the heap buffers it owns — Argon2 memory and scratch, scrypt ROMix buffers, derived keys, and its own password copies — and exposes `wipe_bytes` for yours. It cannot wipe the caller's original password string, copies made elsewhere, registers, stack slots, or swapped-out pages, and no pure-language wipe can promise the compiler kept every store.
- **KDF caps, on every path.** Encoded hashes are rejected before any KDF work when parameters exceed: Argon2id `m > 262144 KiB`, `t > 10`, `p > 16`, or `m * t > 1048576`; scrypt non-power-of-two `n` or `128 * n * r * p > 256 MiB`; PBKDF2 more than 2,000,000 iterations; or an encoded string longer than 1024 characters. The direct `argon2`/`scrypt`/`pbkdf2_sha256` primitives enforce the same caps (plus output/input length caps and work budgets) and return `Err` on invalid parameters, so no caller path reaches an uncapped allocation. A tampered stored hash therefore cannot turn login into a denial of service. Hashes produced elsewhere above those caps will not verify here, and raw KDF calls above the caps will not run.
- **Argon2d and Argon2i are exposed for completeness** (and so every RFC 9106 vector is checked); Argon2id is the variant to use for passwords.
- **Constant-time is algorithmic.** Comparisons use the standard library constant-time comparison through `primitives.blood`; no implementation can promise cycle-exact timing on every CPU. Treat it as the standard defense, not a physical guarantee.
- **Blood itself is pre-alpha** and its own cryptography/TLS are unaudited upstream. SHA-256, HMAC-SHA256, constant-time comparison, and randomness are the standard library's, reached only through `primitives.blood`; Argon2, BLAKE2b, and scrypt are implemented here from their specs.
- **`url_is_public` judges the literal host only.** A public name can still resolve or rebind to a private address; a server-side fetcher must resolve the name itself, pin the answer with `pin_resolved_url` (all-or-nothing: every A/AAAA answer native public unicast, translation forms refused), connect to the pinned IP literal with SNI/Host on the original name, and re-pin from scratch on every redirect. The package has no DNS or socket capability, so it cannot resolve or connect for you — a fetcher that lets its HTTP client re-resolve the name after pinning reopens the rebinding hole. `valid_url` alone is syntax, not trust: use `url_host_allowed` (host only, port ignored), `url_origin_allowed` (exact origin incl. port), or `safe_redirect_path` for redirect targets.
- **Audit redaction is best-effort.** `redact_secrets` recognises secret-bearing keys, Bearer/Basic credentials, JWT shapes, and URL userinfo; a bare secret with no key or shape is not recognised. The hash chain makes edits to the retained window detectable, but only pinning `AuditLog.last_chain` outside the log makes it evident against a full rewrite.
- **Fetch metadata is a second layer, not the layer.** Browsers that omit the headers yield `Unknown`, which must fall back to the CSRF token; a cross-site top-level GET navigation is allowed by design, so never put a state change behind GET.
- **Sessions are stateless.** Logout/password-change revocation uses the persistent `RevocationList`: record the session id with its expiry, store the HMAC-wrapped `serialize` output, pin the newest `issued_at` as the rollback watermark, reissue before `next_update`, and verify with `verify_session_keys_revocation_list` (a stale/malformed list refuses every session — availability is traded for never silently un-revoking; subject-wide revocation still means revoking every live session id or rotating keys). The bare `verify_session_keys_revoked` denylist remains for callers assembling their own list; rotation preserves the original issued-at and cannot extend a session past issued-at + 30 days. Passwords are capped at 1024 bytes (empty/over-cap refused, never truncated) and CSRF/double-submit tokens must be canonical random tokens — see CHANGELOG.
- **You still own the deployment:** secret storage, TLS termination, database access control, and dependency hygiene are outside this package.

## Security

Threat model, design decisions, and responsible disclosure: [SECURITY.md](SECURITY.md).

## License

MIT (`SPDX-License-Identifier: MIT`; see [LICENSE](LICENSE) and
[NOTICE](NOTICE)).
