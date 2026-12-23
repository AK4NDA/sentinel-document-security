# Rationale: step up authentication for sensitive reads

Decision record for [index.md](index.md). `/develop` does not need this file.

## Context

Today a single authenticated session (password plus TOTP at login, then an 8 hour sliding session cookie) authorizes every document download equally. Spec 0004 made the second factor mandatory at login, but once the session exists nothing distinguishes a routine metadata read from pulling the bytes of a TOP_SECRET document. Scope feature 17 asks for fresh TOTP before downloading Secret or Top Secret content, reusing the MFA plumbing, with lower classifications staying single factor, every step up event audited, and failed codes counting toward the shared lockout.

The forces shaping the design: the repo already has a proven pending token pattern (`mfa_challenges` storing SHA-256 hashes, 5 attempt cap, expiry, replay protection via `totp_last_counter`), a shared lockout service, and hash chained auditing inside the business transaction. The frontend is deferred scope, so whatever flow is chosen must be drivable by a plain API client. Downloads happen through exactly two endpoints, both already funneling through `_readable_document`, which makes the gate point unambiguous.

## Options considered

### Option 1: TOTP code on every sensitive download request

The client sends the authenticator code alongside each download (header or body) and the server verifies it inline. No challenge or grant storage at all.

**Pros**:
- Smallest possible state: nothing new to store, expire, or revoke.
- Freshest possible proof per download; no grant window to reason about.

**Cons**:
- Worst client experience by far: a new code every file, and TOTP codes cannot be pre fetched so parallel downloads serialize on the authenticator.
- A code sent per request still needs replay protection, which already forces `totp_last_counter` bookkeeping; the "simple" option is not actually simpler in the crypto path.
- Scope's "correct code completes the download within its validity window" phrasing implies a windowed grant, not per request proof.

### Option 2: Short lived grant token after one TOTP confirm

A gated download returns 403 carrying a pending challenge; the client posts the code to a confirm endpoint and receives a grant token valid for a few minutes; subsequent sensitive downloads present the grant in a header.

**Pros**:
- One prompt covers a browsing session, matching how users actually work.
- Reuses the existing opaque token pattern verbatim: `secrets.token_urlsafe`, SHA-256 at rest, expiry, per user scoping.
- Grant lifetime is independent of session lifetime, so the 8 hour sliding session and the 5 minute step up window stay cleanly separated.
- Revocation is a row delete, easy to hook into disable, password reset, and MFA reset.

**Cons**:
- Two new artifacts to reason about (challenge reuse plus a new grant table) and one extra round trip per window.
- A stolen grant token plus a live session is usable until expiry; mitigated by the short TTL and the fact that grants die with the account security events.

### Option 3: Step up flag on the session row

Add `sessions.stepped_up_at` (or similar); a successful confirm stamps the session and downloads check the timestamp.

**Pros**:
- No new table; the session already exists and is already revoked on the right events.

**Cons**:
- Couples a security elevation to session mechanics: sliding expiry, session revoke, and "revoke all sessions" semantics all interact with the flag in ways that need careful definition.
- Per user grants were chosen over per session deliberately; a session bound flag cannot express "this user stepped up" independently of which device holds the session, and refresh or reissue edge cases multiply.
- Weaker audit story: the grant issuance is a first class event worth its own row, not a column mutation.

## Rationale

Option 2 wins because it matches the scope's own wording (a validity window after a correct code) and slots into plumbing the codebase already trusts: the challenge half is literally `mfa_challenges` with a `purpose` column, and the grant half mirrors the session token storage pattern. Option 1 fails on usability and does not actually remove the replay bookkeeping. Option 3 saves one table but entangles step up with session lifecycle for no real gain, and the per user grant model was confirmed with the engineer.

Two sub decisions fell out of the same reasoning. Challenges reuse `mfa_challenges` rather than a parallel table because the row shape (hash, expiry, attempts, consumed) is identical and the only new need is telling login challenges from step up challenges, which a `purpose` column expresses with one filter. Grant storage is a new small table rather than more columns on sessions or users because grants are issued, expire, and are revoked independently of both.

The gate placement is forced by correctness, not taste: `_readable_document` must run first so denied callers get the existing 404/403 and never learn whether step up exists, and the classification check must use the served version's classification because `read_version_content` can serve a version whose classification differs from the current one. Applying step up after share admission (rather than keying on clearance) keeps the rule about content sensitivity, which is what the scope row describes.

