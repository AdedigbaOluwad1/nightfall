import { observePii } from "../analysis/observe.js";
import type { Session, SessionRequest, SessionResponse } from "../session/index.js";

export interface AttemptResult {
  /** The attempt confirmed a vuln / reached an objective signal. */
  ok: boolean;
  note: string;
  status?: number;
  /** Failure was transient (transport error / 5xx) — safe to retry. */
  transient?: boolean;
  /** Whether the technique even applies here (false on 404 / hard block). */
  applicable?: boolean;
  /**
   * Independent observations that support `ok`. The loop confirms a finding
   * only when two or more of these corroborate each other (see `interpret`),
   * so a single-signal hit — the classic decoy / false positive — is treated
   * as an unproven lead, never an auto-confirmed finding.
   */
  signals?: string[];
  /**
   * A reachable but unprovable-by-safe-read lead (race / SSRF / proto-pollution
   * / XS-leak class). Never `ok`; the loop persists it as an informational
   * finding for a human, rather than discarding it.
   */
  review?: boolean;
  evidence?: { request: string; response: string; note?: string };
}

export interface AttemptOpts {
  /** Route through the stateful session (vs. a raw tool call). */
  useSession: boolean;
  /** The specific in-scope URL this attempt targets. */
  url: string;
  /** Lowercased tokens from the objective used as a generic success signal. */
  objectiveHint?: string[];
}

/**
 * A single exploit attempt. This is the one deliberately small, lab-specific
 * surface: hand-written attempts against the authorized target go HERE, each
 * narrow and readable. It is NOT a generalized exploit toolkit and embeds no
 * payload library — that is an anti-pattern for an authorized agent.
 *
 * `attempt` dispatches on the (free-form, LLM-authored) `technique` string: a
 * small switch of per-technique, non-destructive checks, each firing `ok: true`
 * only when its OWN signal is observed, so a grounded candidate and an
 * ungrounded one no longer share the same outcome. Anything unrecognized falls
 * back to the baseline access probe, so nothing regresses.
 *
 * Every check is a safe, read-only probe: it routes a gated request through the
 * session and reports a structured, interpretable result (confirmed / transient
 * / not-applicable) for the recover loop. None mutate target state. A check
 * reports the independent `signals` it observed; the loop requires two before it
 * confirms, so a lone noisy match cannot become a finding.
 */
export async function attempt(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  switch (classify(technique)) {
    case "sqli":
      return sqlInjectionCheck(session, technique, opts);
    case "xss":
      return xssCheck(session, technique, opts);
    case "mxss":
      return mutationXssCheck(session, technique, opts);
    case "cache":
      return cacheExposureCheck(session, technique, opts);
    case "pathbypass":
      return pathNormalizationCheck(session, technique, opts);
    case "csrf":
      return csrfCheck(session, technique, opts);
    case "traversal":
      return pathTraversalCheck(session, technique, opts);
    case "cmdi":
      return commandInjectionCheck(session, technique, opts);
    case "bac":
      // A broken-access-intent technique may reach the known admin surface.
      return accessControlCheck(session, technique, opts, true);
    case "manual":
      // A real but stateful / cross-origin class (race, prototype pollution,
      // XS-leak, SSRF exfil) that cannot be confirmed by a single safe,
      // non-destructive read. We refuse to fake a signal: probe the surface for
      // reachability only and report it as a lead for manual confirmation,
      // never an auto-confirmed finding.
      return manualReviewProbe(session, technique, opts);
    default:
      // The true fallback: baseline access probe of opts.url only, so an
      // unrecognized technique never auto-confirms off another surface.
      return accessControlCheck(session, technique, opts, false);
  }
}

type Kind =
  | "sqli"
  | "xss"
  | "mxss"
  | "cache"
  | "pathbypass"
  | "csrf"
  | "traversal"
  | "cmdi"
  | "bac"
  | "manual"
  | "fallback";

/** Map free-form LLM technique text onto a check via normalized keywords. */
function classify(technique: string): Kind {
  const t = technique.toLowerCase();
  if (t.includes("sql")) return "sqli"; // "SQL injection", "SQLi", "blind SQL"
  // Mutation / sanitizer-bypass XSS is checked apart from reflected XSS: its
  // signal is raw sanitizer-sensitive markup surviving, not a plain reflection.
  if (
    t.includes("mutation xss") ||
    t.includes("mxss") ||
    t.includes("sanitizer") ||
    t.includes("sanitize-html") ||
    t.includes("dompurify") ||
    t.includes("parser differential xss") ||
    t.includes("mutation-based")
  )
    return "mxss";
  if (t.includes("xss") || t.includes("cross-site scripting") || t.includes("cross site scripting"))
    return "xss";
  // Web cache deception / poisoning / cache-timing oracle (Varnish/ESI, nginx
  // cache-key quirks). The signal is in the caching headers, read-only.
  if (
    t.includes("cache deception") ||
    t.includes("cache poison") ||
    t.includes("web cache") ||
    t.includes("cache oracle") ||
    t.includes("cache key") ||
    t.includes("esi") ||
    (t.includes("cache") && (t.includes("vary") || t.includes("varnish")))
  )
    return "cache";
  // Path-normalization / URL-parser-differential ACL bypass (percent-encoding
  // of a path letter, backslash-in-authority parser gaps). Read-only status
  // differential; any SSRF follow-up is left to a human (see the check).
  if (
    t.includes("path normaliz") ||
    t.includes("percent-encod") ||
    t.includes("percent encod") ||
    t.includes("url parser") ||
    t.includes("parser differential") ||
    t.includes("acl bypass") ||
    t.includes("path confusion")
  )
    return "pathbypass";
  if (t.includes("csrf") || t.includes("cross-site request") || t.includes("cross site request"))
    return "csrf";
  if (
    t.includes("traversal") ||
    t.includes("file inclusion") ||
    t.includes("lfi") ||
    t.includes("rfi")
  )
    return "traversal";
  if (
    t.includes("command inject") ||
    t.includes("os command") ||
    t.includes("rce") ||
    t.includes("remote code") ||
    t.includes("code execution")
  )
    return "cmdi";
  // Classes that are genuinely present in modern web targets but cannot be
  // confirmed by one safe, non-destructive, same-origin read. Recognized so
  // they do not masquerade as another technique, but routed to a manual-review
  // probe that never fabricates a confirmation.
  if (
    t.includes("race condition") ||
    t.includes("prototype pollution") ||
    t.includes("proto pollution") ||
    t.includes("dom clobber") ||
    t.includes("xs-leak") ||
    t.includes("xsleak") ||
    t.includes("cross-site leak") ||
    t.includes("ssrf")
  )
    return "manual";
  if (
    t.includes("access") || // "broken access control", the loop's "access-probe"
    t.includes("idor") ||
    t.includes("insecure direct object") ||
    t.includes("authorization") ||
    t.includes("auth bypass") ||
    t.includes("privilege") ||
    t.includes("forced brows")
  )
    return "bac";
  return "fallback";
}

// --- shared transport layer ------------------------------------------------

type Base = { status: number; evidence: { request: string; response: string } };

/** A sent request, already classified against the stable transport contract. */
type Sent =
  | { kind: "result"; result: AttemptResult }
  | { kind: "ok"; res: SessionResponse; snippet: string; base: Base };

/**
 * Perform one gated request, applying only the transport/scope contract. The
 * status contract (5xx / 404) is left to the caller, because a check like
 * error-based SQLi needs to read a 5xx body before it is written off as
 * transient. Always returns the response on a successful round-trip.
 */
async function rawSend(session: Session, req: SessionRequest, label?: string): Promise<Sent> {
  const request = label ?? `${req.method ?? "GET"} ${req.url}`;
  let res: SessionResponse;
  try {
    res = await session.request(req);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const blocked = msg.startsWith("blocked by scope gate");
    return {
      kind: "result",
      result: {
        ok: false,
        note: blocked ? "blocked by gate" : `transport error: ${msg}`,
        transient: !blocked,
        applicable: !blocked,
      },
    };
  }

  // Scan every attempt response for exposed PII too (recon covers the crawl;
  // this covers responses reached only during the exploit phase). Best-effort,
  // deduped and recorded by the loop (see agent.ts); the session's auth state
  // rides along so an unauthenticated exposure can be escalated.
  observePii(
    req.url,
    res.body,
    res.headers["content-type"] ?? res.headers["Content-Type"] ?? "",
    session.authenticated === true,
  );

  const snippet = res.body.slice(0, 2000);
  const base = { status: res.status, evidence: { request, response: snippet } };
  return { kind: "ok", res, snippet, base };
}

/** The stable status contract: 5xx → transient, 404/405 → not applicable. */
function statusResult(res: SessionResponse, base: Base): AttemptResult | undefined {
  if (res.status >= 500) {
    return {
      ok: false,
      note: `server error ${res.status}`,
      transient: true,
      applicable: true,
      ...base,
    };
  }
  if (res.status === 404 || res.status === 405) {
    return { ok: false, note: `absent (${res.status})`, applicable: false, ...base };
  }
  return undefined;
}

/**
 * Perform one gated request and apply the loop-wide contract uniformly:
 * transport/scope error, 5xx (transient), 404/405 (not applicable). Returns
 * either a terminal `result` or the usable response for a per-technique signal.
 */
async function send(session: Session, req: SessionRequest, label?: string): Promise<Sent> {
  const sent = await rawSend(session, req, label);
  if (sent.kind === "result") return sent;
  const terminal = statusResult(sent.res, sent.base);
  return terminal ? { kind: "result", result: terminal } : sent;
}

/** Read the body of a single GET, or "" when the round-trip never landed. */
async function peekBody(session: Session, url: string): Promise<string> {
  const sent = await rawSend(session, { url }, `GET ${url}`);
  return sent.kind === "ok" ? sent.snippet : "";
}

/** Case-insensitive header read; "" when absent. */
function header(headers: Record<string, string>, name: string): string {
  const want = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === want) return v;
  }
  return "";
}

/** Append a query parameter without clobbering an existing query string. */
function withParam(url: string, key: string, value: string): string {
  try {
    const u = new URL(url);
    u.searchParams.set(key, value);
    return u.toString();
  } catch {
    const sep = url.includes("?") ? "&" : "?";
    return `${url}${sep}${encodeURIComponent(key)}=${encodeURIComponent(value)}`;
  }
}

/** True when the URL is the bare site root — no path and no query to probe. */
function isRoot(url: string): boolean {
  try {
    const u = new URL(url);
    return (u.pathname === "/" || u.pathname === "") && u.search === "";
  } catch {
    return false;
  }
}

// Lab-specific surfaces for the authorized first target (OWASP Juice Shop).
// This file is the one deliberately lab-specific surface (see the header), so
// the known endpoints live here. A hypothesis candidate reaches `attempt` with
// only the site root as its probe URL (the loop's default), so when handed the
// root we steer each technique to the surface where its signal actually lives;
// a more specific in-scope URL (e.g. one recon discovered) is used verbatim.
//
// KNOWN GAP (do not rely on these for real targets): these two constants are
// OWASP-Juice-Shop paths. The injection-family checks fall back to them when
// handed the bare root, so on any other target those checks probe a path that
// does not exist (→ 404 / not-applicable). The real fix is for the loop to
// drive each technique across every `ReconResult.endpoints` entry rather than
// only `endpoints[0] ?? target` (see agent.ts `probeUrl`). The newer
// web-technique checks below (mXSS, cache, path-normalization) therefore do NOT
// steer to these constants — they operate on `opts.url` directly, so they fire
// correctly the moment recon hands them a real discovered endpoint and simply
// no-op on the bare root instead of chasing a Juice-Shop path.
const SEARCH_SURFACE = "/rest/products/search";
const ADMIN_CONFIG_SURFACE = "/rest/admin/application-configuration";

/** When `url` is the bare root, retarget to a known in-scope surface `path`. */
function surfaceFor(url: string, path: string): string {
  if (!isRoot(url)) return url;
  try {
    return new URL(path, new URL(url).origin).toString();
  } catch {
    return url;
  }
}

// --- per-technique checks --------------------------------------------------

const SQL_ERROR =
  /\bsql(ite)?(3)?\b|SQLITE_ERROR|syntax error|unterminated|ORA-\d{3,}|psql:|postgres|mysql_fetch|near ["']|unrecognized token|no such column/i;

/**
 * SQL injection — error-based, non-destructive: append a quote-pair that closes
 * both single- and double-quoted string contexts and look for a leaked DB
 * error. Read-only; it provokes a parse error, never a write. The leaked error
 * often rides a 5xx, so this check reads the body BEFORE the status contract —
 * a DB error in a 500 is a confirmed finding here, not a transient failure.
 *
 * Two independent signals: (1) a DB-error signature appears for the quote probe,
 * and (2) the same surface with a benign value does NOT leak that error — so the
 * error is attributable to the injection, not to a generic error page (a common
 * decoy). Only then is the lead strong enough for the loop to confirm.
 */
async function sqlInjectionCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const base = surfaceFor(opts.url, SEARCH_SURFACE);
  const url = withParam(base, "q", `'"`);
  const sent = await rawSend(session, { url }, `GET ${url}`);
  if (sent.kind === "result") return sent.result;
  const { res, snippet, base: ev } = sent;

  if (SQL_ERROR.test(snippet)) {
    const baseline = await peekBody(session, withParam(base, "q", "nfbaseline"));
    const attributable = !SQL_ERROR.test(baseline);
    if (attributable) {
      return {
        ok: true,
        note: `${technique}: DB error surfaced by a quote probe and absent on a benign baseline (error-based SQLi)`,
        applicable: true,
        signals: ["db-error-on-quote-probe", "db-error-absent-on-baseline"],
        ...ev,
      };
    }
    // Error on every request → generic error page, not an injection signal.
    return {
      ok: false,
      note: `${technique}: DB-shaped error present on baseline too — not attributable to injection`,
      applicable: true,
      ...ev,
    };
  }
  // No signal: fall back to the stable status contract (5xx transient, 404 n/a).
  return (
    statusResult(res, ev) ?? {
      ok: false,
      note: `${technique}: no DB error from quote probe`,
      applicable: true,
      ...ev,
    }
  );
}

// A benign reflection marker. The angle brackets are the signal: if they come
// back un-encoded in an HTML body, the sink does not escape — no script runs.
const XSS_MARKER = "nfx7q9<i>";

/**
 * Reflected XSS — non-destructive: send a benign marker and confirm its angle
 * brackets are echoed verbatim (un-escaped) into an HTML response. No active
 * script payload, no execution.
 *
 * Two signals: the marker is reflected un-escaped, AND the response is served as
 * HTML (an un-escaped reflection into JSON is not a script-execution context).
 */
async function xssCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const url = withParam(surfaceFor(opts.url, SEARCH_SURFACE), "q", XSS_MARKER);
  const sent = await send(session, { url }, `GET ${url}`);
  if (sent.kind === "result") return sent.result;
  const { res, snippet, base } = sent;

  const ctype = header(res.headers, "content-type").toLowerCase();
  const isHtml = ctype.includes("html") || snippet.trimStart().startsWith("<");
  if (isHtml && snippet.includes(XSS_MARKER)) {
    return {
      ok: true,
      note: `${technique}: marker reflected un-escaped into HTML (reflected-XSS signal)`,
      applicable: true,
      signals: ["marker-reflected-unescaped", "html-content-type"],
      ...base,
    };
  }
  return {
    ok: false,
    note: `${technique}: marker not reflected un-escaped`,
    applicable: true,
    ...base,
  };
}

// Benign markers for a sanitizer / mutation-XSS probe. Both are inert: no event
// handler, no script, no resource-loading element. The signal is purely whether
// the sanitizer leaves a rawtext element intact around our marker — the
// precondition for a parser-differential mutation (as in the sanitize-html /
// DOMPurify re-serialization bypasses), not script execution itself.
const MXSS_TEXT = "nfmx3k";
// A rawtext element with a deliberately malformed close. A sanitizer that
// re-serializes correctly drops or neutralizes it; a vulnerable one preserves
// the raw element, which is the mutation precondition.
const MXSS_PROBE = `<style>${MXSS_TEXT}</style`;
const RAWTEXT_SURVIVED = /<\s*(style|xmp|noscript|noembed|textarea|title|iframe)\b/i;

/**
 * Mutation / sanitizer-bypass XSS — non-destructive precondition probe. Sends a
 * benign rawtext element with a malformed close tag and checks whether the raw,
 * un-neutralized markup survives in an HTML response. Surviving rawtext markup
 * is the parser-differential precondition behind sanitizer bypasses (e.g.
 * sanitize-html rawtext handling, DOMPurify re-serialization): what one parser
 * treats as text another re-parses as markup. It never submits a script or an
 * executing payload — confirming actual execution is a Tier-2 / manual step.
 *
 * Operates on `opts.url` directly (no Juice-Shop steering) so it fires on a real
 * discovered endpoint and no-ops on the bare root.
 *
 * Two signals: our literal marker survives verbatim, AND a rawtext element
 * survives around it — together indicating the sanitizer passed raw markup
 * through rather than escaping or dropping it.
 */
async function mutationXssCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  if (isRoot(opts.url)) {
    return {
      ok: false,
      note: `${technique}: no parameterized endpoint to probe (bare root) — needs a discovered sink`,
      applicable: false,
    };
  }
  const url = withParam(opts.url, "q", MXSS_PROBE);
  const sent = await send(session, { url }, `GET ${url}`);
  if (sent.kind === "result") return sent.result;
  const { res, snippet, base } = sent;

  const ctype = header(res.headers, "content-type").toLowerCase();
  const isHtml = ctype.includes("html") || snippet.trimStart().startsWith("<");
  const markerSurvived = snippet.includes(MXSS_TEXT);
  const rawtextSurvived = RAWTEXT_SURVIVED.test(snippet);
  if (isHtml && markerSurvived && rawtextSurvived) {
    return {
      ok: true,
      note: `${technique}: raw marker and a rawtext element survived sanitization (mutation-XSS precondition; verify execution on Tier 2)`,
      applicable: true,
      signals: ["raw-marker-survived", "rawtext-element-survived"],
      ...base,
    };
  }
  return {
    ok: false,
    note: `${technique}: sanitizer neutralized the rawtext probe (no mutation precondition)`,
    applicable: true,
    ...base,
  };
}

/**
 * Web cache deception / poisoning / cache-timing oracle — read-only. Fetches the
 * surface, then re-fetches it with a junk query parameter, and inspects the
 * caching headers for a shared cache that keys too loosely (as in the Varnish
 * ESI header-stripping and nginx query-insensitive-key classes):
 *   - a shared-cache hit indicator (`Age`, `X-Cache: HIT`) or a public/un-scoped
 *     `Cache-Control` while the response still carries user/session content;
 *   - no `Vary: Cookie`, so one user's cached page can be served to another;
 *   - or the junk-query variant returning a byte-identical cached body, meaning
 *     the cache key ignores the query string (poisoning / deception surface).
 * All reads; it never leaves a poisoned key behind for a real user.
 *
 * Two of three INDEPENDENT signals required: (A) a genuine shared-cache HIT of a
 * user-state response, (B) a publicly-cacheable user-state response with no
 * Vary:Cookie, or (C) a query-insensitive cache key. (A) needs a real Age/X-Cache
 * hit — being marked `public` alone is not enough — so a plain public+cookie page
 * no longer trips two signals on its own.
 */
async function cacheExposureCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const first = await send(session, { url: opts.url });
  if (first.kind === "result") return first.result;
  const { res, snippet, base } = first;

  const cacheControl = header(res.headers, "cache-control").toLowerCase();
  const age = header(res.headers, "age");
  const xcache = header(res.headers, "x-cache").toLowerCase();
  const vary = header(res.headers, "vary").toLowerCase();
  const setCookie = header(res.headers, "set-cookie");

  // An ACTUAL shared-cache hit (behavioral evidence), distinct from merely being
  // marked cacheable (configuration). A `Cache-Control: public` alone is NOT a hit.
  const cacheHit = age !== "" || xcache.includes("hit");
  const publicCacheable =
    cacheControl.includes("public") &&
    !cacheControl.includes("private") &&
    !cacheControl.includes("no-store");
  const carriesUserState = setCookie !== "";
  const varyProtectsCookie = vary.includes("cookie");

  // Second read with a junk query param: identical body back with a hit marker
  // means the cache key ignores the query string.
  const bustUrl = withParam(opts.url, "nfcb", String(Date.now()));
  const second = await peekBody(session, bustUrl);
  const queryInsensitiveKey = second !== "" && second === snippet && cacheHit;

  // Three INDEPENDENT signals — no one implies another, so corroboration is real:
  //  (A) behavioral: a response carrying user state was actually served from a
  //      shared cache (a genuine hit), regardless of Vary;
  //  (B) configurational: a user-state response is marked publicly cacheable with
  //      no Vary:Cookie — the misconfiguration, independent of any observed hit;
  //  (C) the cache key ignores the query string.
  // The old pair was a strict subset (both fired on public+cookie+no-vary with no
  // real hit), auto-confirming a false positive; (A) now needs a real hit.
  const signals: string[] = [];
  if (cacheHit && carriesUserState) signals.push("shared-cache-hit-of-user-response");
  if (publicCacheable && carriesUserState && !varyProtectsCookie)
    signals.push("misconfigured-public-cache-no-vary");
  if (queryInsensitiveKey) signals.push("cache-key-ignores-query");

  if (signals.length >= 2) {
    return {
      ok: true,
      note: `${technique}: shared cache keyed too loosely over a user-scoped response (${signals.join(", ")})`,
      applicable: true,
      signals,
      ...base,
    };
  }
  return {
    ok: false,
    note: `${technique}: no loose shared-cache signal (control="${cacheControl}", age="${age}", vary="${vary}")`,
    applicable: true,
    ...base,
  };
}

/** Percent-encode the first alphabetic character of a URL's last path segment. */
function encodeFirstPathAlpha(url: string): string | undefined {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return undefined;
  }
  const segs = u.pathname.split("/");
  const last = segs[segs.length - 1] ?? "";
  const idx = last.search(/[A-Za-z]/);
  if (idx === -1) return undefined;
  const ch = last[idx] as string;
  const enc = `%${ch.charCodeAt(0).toString(16).padStart(2, "0")}`;
  segs[segs.length - 1] = last.slice(0, idx) + enc + last.slice(idx + 1);
  // Build the href by hand: assigning to URL.pathname would re-decode the octet.
  return `${u.origin}${segs.join("/")}${u.search}`;
}

/**
 * Path-normalization / URL-parser-differential ACL bypass — read-only status
 * differential. Requests the path as-is, then a variant with one path letter
 * percent-encoded, and confirms when the encoded form reaches content the plain
 * form was denied (e.g. an edge/WAF path rule that matches the literal path but
 * the origin normalizes the encoding, as in the Clearloom-class bypass). It only
 * GETs; it never drives the SSRF that such a bypass can enable — reaching an
 * internal host is out of scope for an automated probe (and the scope gate would
 * block it), so that escalation is reported as a manual follow-up.
 *
 * Two signals: the encoded variant clears a block the plain path hit (status
 * barrier dropped) AND it returns materially more body than the plain path.
 */
async function pathNormalizationCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const encoded = encodeFirstPathAlpha(opts.url);
  if (!encoded || encoded === opts.url) {
    return {
      ok: false,
      note: `${technique}: no path segment to re-encode on this URL`,
      applicable: false,
    };
  }

  const plain = await rawSend(session, { url: opts.url }, `GET ${opts.url}`);
  if (plain.kind === "result") return plain.result;
  const enc = await rawSend(session, { url: encoded }, `GET ${encoded}`);
  if (enc.kind === "result") return enc.result;

  const blockedPlain =
    plain.res.status === 401 || plain.res.status === 403 || plain.res.status === 404;
  const allowedEnc = enc.res.status >= 200 && enc.res.status < 300;
  const gainedBody = enc.snippet.length > plain.snippet.length + 64;

  const signals: string[] = [];
  if (blockedPlain && allowedEnc) signals.push("status-barrier-dropped-when-encoded");
  if (gainedBody && allowedEnc) signals.push("content-reachable-only-when-encoded");

  if (signals.length >= 2) {
    return {
      ok: true,
      note: `${technique}: percent-encoding a path letter bypassed the path rule (plain ${plain.res.status} → encoded ${enc.res.status}); SSRF escalation needs manual follow-up`,
      applicable: true,
      signals,
      ...enc.base,
    };
  }
  return {
    ok: false,
    note: `${technique}: encoding the path changed nothing (plain ${plain.res.status}, encoded ${enc.res.status})`,
    applicable: true,
    ...enc.base,
  };
}

/**
 * CSRF — non-destructive: fetch the surface and inspect whether a session
 * cookie is issued without SameSite protection and no anti-CSRF token is in
 * play. GET-only; it never submits a forged state-changing request.
 *
 * Two independent signals: a session cookie lacks SameSite, AND no anti-CSRF
 * token is present anywhere in the headers or body.
 */
async function csrfCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const sent = await send(session, { url: opts.url });
  if (sent.kind === "result") return sent.result;
  const { res, snippet, base } = sent;

  const setCookie = header(res.headers, "set-cookie").toLowerCase();
  const hasSession = /sess|sid|token|auth|connect\.sid/.test(setCookie);
  const sameSite = setCookie.includes("samesite");
  const hasAntiCsrf =
    /csrf|xsrf/i.test(JSON.stringify(res.headers)) || /csrf|xsrf|_token/i.test(snippet);

  if (hasSession && !sameSite && !hasAntiCsrf) {
    return {
      ok: true,
      note: `${technique}: session cookie set without SameSite and no anti-CSRF token (CSRF-exposed)`,
      applicable: true,
      signals: ["session-cookie-without-samesite", "no-anti-csrf-token"],
      ...base,
    };
  }
  return {
    ok: false,
    note: `${technique}: CSRF defenses present or no session cookie issued`,
    applicable: true,
    ...base,
  };
}

const TRAVERSAL_HIT =
  /root:[x*]?:0:0:|\[boot loader\]|\[fonts\]|; for 16-bit app support|daemon:.*:\/usr\/sbin/i;

/**
 * Path traversal / file inclusion — non-destructive read: ask for a file above
 * the web root via a dot-dot sequence and confirm host-file contents leak. It
 * only reads; it writes nothing.
 *
 * Two signals: a host-file signature appears for the dot-dot path, AND a benign
 * filename on the same surface does NOT leak it (so the leak is attributable to
 * the traversal, not a page that always echoes that text).
 */
async function pathTraversalCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const base = surfaceFor(opts.url, SEARCH_SURFACE);
  const url = withParam(base, "file", "../../../../etc/passwd");
  const sent = await send(session, { url }, `GET ${url}`);
  if (sent.kind === "result") return sent.result;
  const { snippet, base: ev } = sent;

  if (TRAVERSAL_HIT.test(snippet)) {
    const baseline = await peekBody(session, withParam(base, "file", "nfbaseline.txt"));
    if (!TRAVERSAL_HIT.test(baseline)) {
      return {
        ok: true,
        note: `${technique}: host file contents leaked via a dot-dot sequence and absent on a benign filename (path-traversal)`,
        applicable: true,
        signals: ["host-file-signature-on-traversal", "signature-absent-on-benign-file"],
        ...ev,
      };
    }
    return {
      ok: false,
      note: `${technique}: host-file-shaped text present on a benign file too — not attributable to traversal`,
      applicable: true,
      ...ev,
    };
  }
  return {
    ok: false,
    note: `${technique}: no file contents leaked`,
    applicable: true,
    ...ev,
  };
}

const CMD_OUTPUT = /uid=\d+\(.*?\)\s+gid=\d+\(|total \d+\s+drwx|root:[x*]?:0:0:/i;

/**
 * Command injection — the most invasive class, kept deliberately conservative:
 * a benign, inert separator probe (`;id`) and a check for shell-output
 * signatures. It confirms only on clear evidence and otherwise reports a plain
 * negative — no destructive payloads, no blind time-based escalation.
 *
 * Two signals: shell-output appears for the separator probe, AND it is absent on
 * a benign baseline value (attributable to the injection).
 */
async function commandInjectionCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const base = surfaceFor(opts.url, SEARCH_SURFACE);
  const url = withParam(base, "q", "; id");
  const sent = await send(session, { url }, `GET ${url}`);
  if (sent.kind === "result") return sent.result;
  const { snippet, base: ev } = sent;

  if (CMD_OUTPUT.test(snippet)) {
    const baseline = await peekBody(session, withParam(base, "q", "nfbaseline"));
    if (!CMD_OUTPUT.test(baseline)) {
      return {
        ok: true,
        note: `${technique}: shell command output observed for the separator probe and absent on a benign value (command injection)`,
        applicable: true,
        signals: ["shell-output-on-probe", "shell-output-absent-on-baseline"],
        ...ev,
      };
    }
    return {
      ok: false,
      note: `${technique}: command-output-shaped text present on baseline too — not attributable`,
      applicable: true,
      ...ev,
    };
  }
  return {
    ok: false,
    note: `${technique}: no command output observed`,
    applicable: true,
    ...ev,
  };
}

/** GET `url` and report whether a reachable page matches the objective tokens. */
async function probeObjective(
  session: Session,
  technique: string,
  url: string,
  hint: string[],
): Promise<AttemptResult> {
  const sent = await send(session, { url });
  if (sent.kind === "result") return sent.result;
  const { res, snippet, base } = sent;

  const hay = `${url} ${snippet}`.toLowerCase();
  const matched = hint.filter((t) => t.length > 2 && hay.includes(t));
  if (res.status < 400 && matched.length > 0) {
    return {
      ok: true,
      note: `${technique}: reached objective signal [${matched.join(", ")}] at ${res.status}`,
      applicable: true,
      signals: [`objective-token:${matched[0]}`, `reachable-${res.status}`],
      ...base,
    };
  }
  return {
    ok: false,
    note: `${technique}: reachable (${res.status}), no objective signal`,
    applicable: true,
    ...base,
  };
}

/**
 * A real but stateful / cross-origin class — race conditions, prototype
 * pollution, DOM clobbering, XS-leaks, SSRF exfiltration — that cannot be
 * confirmed by one safe, non-destructive, same-origin read, and whose naive
 * "confirmation" would mean mutating target state or firing at internal hosts.
 * We refuse to fabricate a signal: probe the surface for reachability only and
 * report it as an unproven lead (never `ok`), so the loop pivots and a human
 * picks it up. This keeps the "no unprovable-impact finding" discipline.
 */
async function manualReviewProbe(
  session: Session,
  technique: string,
  opts: AttemptOpts,
): Promise<AttemptResult> {
  const sent = await send(session, { url: opts.url });
  if (sent.kind === "result") return sent.result;
  const { res, base } = sent;
  const reachable = res.status < 400;
  return {
    ok: false,
    note: `${technique}: surface ${reachable ? "reachable" : `status ${res.status}`}; class needs stateful/cross-origin confirmation — flagged for manual review, not auto-confirmed`,
    applicable: reachable,
    review: reachable, // persist the lead for a human when the surface is actually reachable
    ...base,
  };
}

/**
 * Broken access control / baseline probe (also the fallback for unrecognized
 * techniques): a plain GET of a gated surface. Confirms when a reachable page
 * matches the objective tokens — e.g. an admin surface served without the
 * expected auth, provable without any payload. When `steer` is set (a
 * broken-access-intent technique) and it is handed only the site root, it also
 * reaches the known admin surface, since that is where the access signal lives
 * and the root shell alone rarely carries the objective tokens. Unrecognized
 * techniques pass `steer: false`, so they never confirm off a surface the
 * candidate didn't name.
 */
async function accessControlCheck(
  session: Session,
  technique: string,
  opts: AttemptOpts,
  steer: boolean,
): Promise<AttemptResult> {
  const hint = opts.objectiveHint ?? [];
  const direct = await probeObjective(session, technique, opts.url, hint);
  if (direct.ok || !steer || !isRoot(opts.url)) return direct;

  // Root with no signal: try the known broken-access surface before giving up.
  const admin = surfaceFor(opts.url, ADMIN_CONFIG_SURFACE);
  if (admin === opts.url) return direct;
  const viaAdmin = await probeObjective(session, technique, admin, hint);
  return viaAdmin.ok ? viaAdmin : direct;
}
