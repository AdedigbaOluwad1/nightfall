# Auth-Session Module — spec (bounty-ready, Track C step 1)

> Status: design, not built. Target: `packages/core/src/session/`.
> Precedence: `NIGHTFALL.md` → `ARCHITECTURE.md` → this doc. This doc only
> *extends* the existing session layer; it never relaxes the scope gate or the
> rate limiter, which stay load-bearing and deny/throttle-by-default.

## 0. One paragraph

Today a session can log in exactly one way — a cookie-based HTML form, once,
with no proof it worked and no recovery when the cookie dies. To test real
bug-bounty targets Nightfall needs: (1) **more auth kinds** (bearer/JWT, API
key, raw header, OAuth2), (2) **proof of login** (a verifier, not a hopeful
`loggedIn = true`), (3) **re-authentication** when a session expires mid-run,
and (4) **multiple concurrent identities** (A, B, unauthenticated) carried
side-by-side — the foundation the IDOR/BOLA module (step 2) stands on, because
cross-user authz can only be tested with two real identities and an oracle that
diffs their responses. Everything still flows through `fetchGated()`, so the
gate and throttle are unchanged.

## 1. What exists (do not rewrite)

- `Session` interface (`session/index.ts`): `tier`, `authenticated?`, `login()`,
  `request()`, `screenshot?()`, `dispose()`.
- `HttpSession` (Tier 1): cookie jar, `fetchGated()` → gate check → throttle →
  fetch. Form login parses CSRF/hidden fields. **Keep this path intact.**
- `BrowserSession` (Tier 2), `RateLimiter` (serialized min-interval throttle).
- `ScopeFile.credentials[]`: `{ boundary, loginUrl, username, password }`.

The three invariants that must survive every change:
1. **Every** outbound request goes through `fetchGated()` (gate → throttle).
2. A scope block **fails closed** and propagates.
3. Credentials and tokens are **never** emitted to the event bus, logs, the
   report, or evidence files — only to the target, over the gated request.

## 2. Schema change — `Credentials` (`scope/schema.ts`)

Make the credential a tagged union by `kind`; keep the current form login as the
default so existing scope files parse unchanged.

```ts
const BaseCred = z.object({ boundary: z.string(), label: z.string().optional() });

const FormCred = BaseCred.extend({
  kind: z.literal("form").default("form"),
  loginUrl: z.string().url(),
  username: z.string(),
  password: z.string(),
  // optional: a verifier override (see §4); else inferred
  verifyUrl: z.string().url().optional(),
  verifyContains: z.string().optional(),
});

const BearerCred = BaseCred.extend({
  kind: z.literal("bearer"),
  token: z.string(),                 // static token, OR
  tokenUrl: z.string().url().optional(),   // OAuth2 client-credentials / refresh
  clientId: z.string().optional(),
  clientSecret: z.string().optional(),
  refreshToken: z.string().optional(),
  headerName: z.string().default("authorization"),
  headerPrefix: z.string().default("Bearer "),
});

const HeaderCred = BaseCred.extend({
  kind: z.literal("header"),         // API key / cookie string / custom header
  headers: z.record(z.string()),     // injected verbatim on every request
});

const Credentials = z.discriminatedUnion("kind", [FormCred, BearerCred, HeaderCred]);
```

Rules: `credentials[]` may now hold **several entries per logical identity** via
`boundary`; `label` names the identity ("victim", "attacker", "admin") for the
multi-identity manager and for report captions. Secrets still live only in the
scope file (already gitignored handling upstream).

## 3. `AuthStrategy` — pluggable per `kind`

Split auth out of `HttpSession` so a session *has* a strategy instead of
hard-coding form login.

```ts
interface AuthStrategy {
  readonly kind: "form" | "bearer" | "header";
  /** Perform/refresh auth using gated fetch. Returns headers to attach to
   *  every subsequent request (empty for cookie-only form auth). */
  authenticate(fetchGated: GatedFetch, jar: CookieJar): Promise<Record<string,string>>;
  /** Headers to attach to each request after authenticate() (token, api key). */
  authHeaders(): Record<string, string>;
}
```

- `FormAuth`: the current `parseLoginForm` + POST path, moved verbatim. Returns
  `{}` (auth lives in the cookie jar).
- `BearerAuth`: static `token`, or POST to `tokenUrl` (OAuth2
  `grant_type=client_credentials` / `refresh_token`) → cache token + `expires_in`.
  `authHeaders()` → `{ [headerName]: headerPrefix + token }`.
- `HeaderAuth`: returns the configured headers directly.

`HttpSession` keeps its `fetchGated`, jar and limiter; `login()` now delegates to
`strategy.authenticate()`, then merges `strategy.authHeaders()` into every
`request()`.

## 4. Login verification (replace the hopeful flag)

`login()` must not set `authenticated = true` just because a POST returned. Add a
**verifier** run through `fetchGated` after auth:

- `verifyUrl` + `verifyContains` if given; else a default probe of the
  **`target`** (a protected page, NOT the login page) asserting we are not
  bounced to a login screen (401/403 or redirect to a login path).
  Note: a rendered password field is deliberately **not** treated as
  "logged out" — server-rendered login pages and change-password/settings pages
  carry one on an authenticated session (review finding #1/#5). Use
  `verifyContains` for a strong positive signal on such apps.
- On pass → `authenticated = true`, emit `session.login { boundary, tier }`
  (no secrets). On fail → `authenticated = false`, emit
  `session.auth_failed { boundary, reason }`, and `login()` throws so the loop
  treats the identity as unusable rather than silently anonymous.

Expose `verify(): Promise<boolean>` on the session for reuse by §5.

## 5. Re-authentication (survive mid-run expiry)

Wrap `request()` so an expired session self-heals, bounded and observable:

- **Detect expiry**: response is 401/403-with-login, or a redirect to the login
  URL, or body matches the login-form signature.
- **Recover**: call `login()` again at most **once** per request (guard against
  loops); if re-auth + verify succeeds, replay the original request **once**.
- If recovery fails, return the original failing response (do **not** retry
  blindly) and emit `session.reauth_failed`. Every re-auth is one more set of
  gated, throttled requests — never a burst.
- Emit `session.reauth { boundary }` on success. Count re-auths per run; if they
  exceed a small cap (e.g. 3) stop re-authing and surface it (likely a broken
  credential, not transient expiry).

## 6. Multi-identity manager (foundation for IDOR/BOLA, step 2)

New `SessionManager` holds one session per `label` plus a shared unauth session,
all sharing **one** `RateLimiter` so the global rate cap holds across identities.

```ts
class SessionManager {
  constructor(scope, gate) { /* one RateLimiter shared by all */ }
  async identity(label: string): Promise<Session>;  // lazy login + verify, cached
  anonymous(): Session;                              // no credentials
  labels(): string[];                                // from scope.credentials
  async disposeAll(): Promise<void>;
}
```

Why it matters: BOLA/IDOR is *defined* by "identity B can reach identity A's
object." Step 2's diff oracle will: fetch resource as A (expect 200 w/ A's data),
fetch the **same** resource id as B and as anonymous, and flag when B/anon get
A's data instead of 401/403/404. The manager is what makes "as A / as B / as
anon" a one-liner. **Build the manager now; the oracle is step 2.**

Shared throttle note: the single `RateLimiter` must be injected into each
`HttpSession` (constructor already accepts one) so three identities don't each
get their own 1 req/s budget.

## 7. Safety / invariants checklist (must all hold)

- [ ] All auth + verify + re-auth traffic goes through `fetchGated`.
- [ ] Scope block fails closed and propagates (unchanged).
- [ ] One shared `RateLimiter` across all identities.
- [ ] No token/password/cookie value in any `bus.emit`, log, report, or evidence
      file. (Add a redaction unit test that greps emitted events for the secret.)
- [ ] Re-auth bounded (1 replay/request, small per-run cap).
- [ ] `recon` mode still never sends attempt payloads; auth is allowed in recon
      (you must log in to inventory authed surface) but nothing mutating.
- [ ] No credential ever widens scope — gate decides reachability, not auth.

## 8. Tests (extend `packages/core/test/`)

- `auth-strategy.test.ts`: form (existing path still green), bearer static,
  bearer via tokenUrl (mock), header injection.
- `auth-verify.test.ts`: verifier passes on authed probe, fails on
  redirect-to-login / 401 → `login()` throws.
- `reauth.test.ts`: first request 401 → re-auth → replayed request 200; re-auth
  failure returns original 401, no loop; cap enforced.
- `session-manager.test.ts`: `identity("A")` and `identity("B")` are distinct
  jars; shared limiter spaces requests across identities (reuse the injectable
  `Clock`); `anonymous()` carries no auth headers.
- `redaction.test.ts`: run a full login, assert no secret substring appears in
  captured bus events.

## 9. Build order (milestones)

1. ✅ Schema union + keep existing form scope files parsing (green tests). — DONE 2026-12-26
2. ✅ Extract `FormAuth` from `HttpSession` behind `AuthStrategy` (no behavior
   change; all current tests pass). — DONE 2026-12-26 (`session/auth.ts`)
3. ✅ Add `BearerAuth` + `HeaderAuth` + `authHeaders()` merge in `request()`. — DONE 2026-12-26 (`auth-strategy.test.ts`, 66/66 green)
4. ✅ Add login verification (`verify()`), wire into `login()`. — DONE 2026-12-26 (`session.auth_failed` event; probes verifyUrl/verifyContains or loginUrl/target)
5. ✅ Add re-auth wrapper around `request()`. — DONE 2026-12-26 (1 replay/request, `MAX_REAUTHS=3`/run, `session.reauth`/`session.reauth_failed`)
6. ✅ Add `SessionManager` (multi-identity, shared limiter). — DONE 2026-12-26 (`session/manager.ts`: identity/anonymous/labels, one shared RateLimiter)
7. ✅ Redaction test + docs. — DONE 2026-12-26 (`test/httpSession.test.ts` asserts no password/username in emitted events)

**All 7 steps complete (78/78 tests green). → Track C step 2 (IDOR/BOLA diff oracle) is now unblocked: build it on `SessionManager` — fetch a resource id as A, as B, as anon, and flag when B/anon get A's data instead of 401/403/404.**

Keep each step a small PR that leaves the suite green; `HttpSession`'s current
form-login behavior must be byte-for-byte preserved through step 2.
