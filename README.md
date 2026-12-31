# blood-security

🩸 The security layer for Blood Lang applications — part of **Bloodstack**, the application layer for Blood Lang.

Pure Blood. No FFI. Every cryptographic primitive is implemented from its public specification and verified against published test vectors.

**Vision:** the most secure application stack we can prove — every claim in this README is backed by a test in this repository. Where a stronger option exists that we have not proven yet, we say so plainly (see [Honest limits](#honest-limits)).

## What's inside

| Area | What you get | Standard |
|---|---|---|
| Password hashing | scrypt `n=32768, r=8, p=1`, 16-byte OS salt, encoded format with parameter upgrade detection | RFC 7914, OWASP parameters |
| Password hashing (alt) | PBKDF2-HMAC-SHA256, 600,000 iterations | RFC 8018, OWASP parameters |
| Hashing / MAC | SHA-256, HMAC-SHA256 | FIPS 180-4, RFC 2104 |
| Constant-time compare | All token/signature/password comparisons | No early exit, length folded in |
| Secure random | OS randomness via the Blood `Random` service, fail-closed | No weak fallback, ever |
| CSRF | Double-submit token bound to session id via HMAC | Constant-time verify |
| Sessions | HMAC-signed tokens, expiry, secret rotation with grace window | Tamper + expiry tested |
| Rate limiting | Token bucket with injectable clock | Burst + refill tested |
| Input validation | Strict email / URL / username / password policy | Fail-closed, length caps |
| Output encoding | HTML escape | `& < > " '` |
| Security headers | CSP strict (`default-src 'none'`), HSTS preload, nosniff, frame deny, no-referrer, Permissions-Policy, COOP/COEP/CORP, no-store | One call |
| Cookies | `HttpOnly; Secure; SameSite=Lax` session cookie builder | — |
| Audit | Structured audit event log with caller-forwarded sink line | Secrets never logged by design |

## Install

```bash
blood pkg add github:0xLulzSec/blood-security@v0.1.0 --name blood_security
```

Grant the `Random` capability on the dependency edge; salts and tokens come from operating-system randomness, fail-closed.

Or vendor the package and add it as a path dependency in `package.blood`.

## Quick start

```blood
namespace my_app

pub fn main() needs { std.sys.Stdio, std.sys.Random } fails { std.sys.IoError, std.os.Errno } {
    // Hash a password (scrypt, OWASP parameters)
    let encoded = blood_security.hash_password("correct horse battery staple")?
    let ok = blood_security.verify_password("correct horse battery staple", encoded)

    // Signed session token with expiry
    let secret = blood_security.bytes_of("load-this-from-your-secret-store")
    let token = blood_security.session_issue(secret, "user:42", 1735689600, 3600)

    // Strict security headers for every response
    let headers = blood_security.security_headers()

    std.sys.Stdio.write_out("ok=${ok}\n")?
}
```

## Proven by tests

`blood test --release` — **19 passed, 0 failed** (Blood 0.0.28):

- SHA-256 against FIPS 180-4 vectors (empty, `abc`, multi-block)
- HMAC-SHA256 against RFC 4231 test case 1
- PBKDF2-HMAC-SHA256 against published vectors (1 and 4096 iterations)
- scrypt against the RFC 7914 test vector
- Password hash → verify → wrong-password rejection, parameter-upgrade detection, hostile parameter rejection (DoS guard on encoded hashes)
- Session token tamper, wrong-key, and expiry rejection; rotation from a previous secret
- CSRF double-submit: forged value, wrong session, and wrong secret all rejected
- Rate limiter burst, exhaustion, and refill
- Validation: script injection, credential-in-URL, and scheme tricks rejected
- Header set completeness, CSP builder override, cookie attributes, audit hook

Measured on the build machine (release binary): scrypt hash + verify ≈ 0.5 s total. Tune parameters to your hardware; the defaults follow OWASP guidance.

## How it compares

Feature coverage against what general-purpose stacks typically ship in their standard security layer. This is a feature checklist, not a security ranking — no stack can honestly claim that without independent audit.

| Capability | blood-security | Typical framework default |
|---|---|---|
| Memory-hard password hashing by default | ✅ scrypt OWASP params | ⚠️ often bcrypt/PBKDF2, sometimes fast hash |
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
- **Argon2id is the current first choice for password hashing** (OWASP). It is not implemented here yet; scrypt with OWASP parameters is the proven memory-hard option in this package today, with PBKDF2-HMAC-SHA256 at 600,000 iterations as the alternative. Argon2id is on the roadmap and will only ship with published test vectors passing.
- **Pure Blood means no hardware acceleration.** SHA-256 here does not use SHA-NI. That is a performance limit, not a correctness one — parameters are set so the work factor stays meaningful.
- **Constant-time is algorithmic.** The compare loops never exit early, but no pure-language implementation can promise cycle-exact timing on every CPU. Treat it as the standard defense, not a physical guarantee.
- **Blood itself is pre-alpha** and its own cryptography/TLS are unaudited upstream. This package does not depend on upstream crypto; it implements its primitives from spec.
- **You still own the deployment:** secret storage, TLS termination, database access control, and dependency hygiene are outside this package.

## Security

Threat model, design decisions, and responsible disclosure: [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
