import * as cheerio from "cheerio";
import type { CookieJar } from "tough-cookie";
import type {
  BearerCredential,
  Credentials,
  FormCredential,
  HeaderCredential,
} from "../scope/schema.js";

/** The gated fetch a session hands to a strategy: gate-check -> throttle -> fetch. */
export type GatedFetch = (url: string, init?: RequestInit) => Promise<Response>;

/**
 * Pluggable per-credential auth. A session HAS a strategy instead of hard-coding
 * form login. Every network call a strategy makes goes through the `fetchGated`
 * it is handed, so the scope gate and rate limiter stay load-bearing.
 */
export interface AuthStrategy {
  readonly kind: Credentials["kind"];
  /** Perform/refresh auth (cookie jar side effects, token minting). */
  authenticate(fetchGated: GatedFetch, jar: CookieJar, target: string): Promise<void>;
  /** Headers to attach to every request after authenticate() (empty for cookie auth). */
  authHeaders(): Record<string, string>;
}

/** Field names we treat as the username/identity input, in priority order. */
const USER_FIELDS = ["username", "user", "email", "login", "user_name", "name"];
const PASS_FIELDS = ["password", "pass", "passwd", "pwd"];

/**
 * Tier-1 HTML form login. Moved verbatim from HttpSession: GET the login page to
 * seed the session cookie and read real field names / CSRF tokens, then POST.
 * Auth lives in the cookie jar, so authHeaders() is empty.
 */
export class FormAuth implements AuthStrategy {
  readonly kind = "form" as const;
  constructor(private readonly cred: FormCredential) {}

  authHeaders(): Record<string, string> {
    return {};
  }

  async authenticate(fetchGated: GatedFetch, jar: CookieJar, target: string): Promise<void> {
    // GET the login page first: establishes the session cookie and lets us read
    // any CSRF token / real field names out of the form. Fail closed on block.
    let formHtml = "";
    try {
      const page = await fetchGated(this.cred.loginUrl);
      formHtml = await page.text();
    } catch (err) {
      // A hard scope block must propagate; a soft network hiccup should not stop
      // us from still attempting a blind form post below.
      if (err instanceof Error && err.message.startsWith("blocked by scope gate")) throw err;
    }

    const form = this.parseLoginForm(formHtml, this.cred.loginUrl);
    const body = new URLSearchParams();
    // Carry hidden tokens (CSRF, etc.) verbatim — capture, do not invent.
    for (const [k, v] of Object.entries(form.hidden)) body.set(k, v);
    body.set(form.userField, this.cred.username);
    body.set(form.passField, this.cred.password);

    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
    };
    const xsrf = await this.cookieHeaderToken(jar, target);
    if (xsrf) headers["x-csrf-token"] = xsrf;

    await fetchGated(form.action, { method: "POST", headers, body: body.toString() });
  }

  /**
   * Pull real field names + hidden inputs out of the login form. Falls back to
   * common field names when the page gives us nothing (blind form post).
   */
  private parseLoginForm(
    html: string,
    loginUrl: string,
  ): { action: string; userField: string; passField: string; hidden: Record<string, string> } {
    const hidden: Record<string, string> = {};
    let action = loginUrl;
    let userField = USER_FIELDS[0] ?? "username";
    let passField = PASS_FIELDS[0] ?? "password";

    if (html.trim()) {
      const $ = cheerio.load(html);
      // Prefer the form that actually contains a password input.
      const form = $("form")
        .filter((_, el) => $(el).find('input[type="password"]').length > 0)
        .first();
      const scope = form.length ? form : $("form").first();

      const rawAction = scope.attr("action");
      if (rawAction) {
        try {
          action = new URL(rawAction, loginUrl).toString();
        } catch {
          /* keep loginUrl */
        }
      }

      scope.find("input").each((_, el) => {
        const name = $(el).attr("name");
        if (!name) return;
        const type = ($(el).attr("type") ?? "text").toLowerCase();
        if (type === "hidden") hidden[name] = $(el).attr("value") ?? "";
        else if (type === "password") passField = name;
      });

      const named = scope
        .find("input")
        .map((_, el) => $(el).attr("name") ?? "")
        .get();
      const foundUser = named.find((n) => USER_FIELDS.includes(n.toLowerCase()));
      if (foundUser) userField = foundUser;
    }

    return { action, userField, passField, hidden };
  }

  /** Common double-submit pattern: XSRF/CSRF value kept in a cookie. */
  private async cookieHeaderToken(jar: CookieJar, target: string): Promise<string | undefined> {
    try {
      const cookies = await jar.getCookies(target);
      const hit = cookies.find((c) => /csrf|xsrf/i.test(c.key));
      return hit?.value;
    } catch {
      return undefined;
    }
  }
}

/**
 * Token auth: a static bearer token, or an OAuth2 token minted from `tokenUrl`
 * (client-credentials, or refresh-token grant). The token is cached until just
 * before it expires. authHeaders() injects it on every request.
 */
export class BearerAuth implements AuthStrategy {
  readonly kind = "bearer" as const;
  private token?: string;
  private expiresAt = 0;

  constructor(private readonly cred: BearerCredential) {
    this.token = cred.token;
  }

  authHeaders(): Record<string, string> {
    if (!this.token) return {};
    return { [this.cred.headerName]: this.cred.headerPrefix + this.token };
  }

  async authenticate(fetchGated: GatedFetch, _jar?: CookieJar, _target?: string): Promise<void> {
    // Static token: nothing to mint.
    if (!this.cred.tokenUrl) {
      this.token = this.cred.token;
      return;
    }
    // Cached token still valid: skip the round-trip.
    if (this.token && Date.now() < this.expiresAt) return;

    const body = new URLSearchParams();
    if (this.cred.refreshToken) {
      body.set("grant_type", "refresh_token");
      body.set("refresh_token", this.cred.refreshToken);
    } else {
      body.set("grant_type", "client_credentials");
    }
    if (this.cred.clientId) body.set("client_id", this.cred.clientId);
    if (this.cred.clientSecret) body.set("client_secret", this.cred.clientSecret);

    const res = await fetchGated(this.cred.tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
    const data = (await res.json().catch(() => ({}))) as {
      access_token?: string;
      expires_in?: number;
    };
    if (data.access_token) {
      this.token = data.access_token;
      // Refresh 60s early; default to a 1h lifetime when the server omits it.
      this.expiresAt = Date.now() + (data.expires_in ?? 3600) * 1000 - 60_000;
    }
  }
}

/** API key / custom header / raw cookie string: inject the headers verbatim. */
export class HeaderAuth implements AuthStrategy {
  readonly kind = "header" as const;
  constructor(private readonly cred: HeaderCredential) {}

  authHeaders(): Record<string, string> {
    return { ...this.cred.headers };
  }

  async authenticate(_fetchGated?: GatedFetch, _jar?: CookieJar, _target?: string): Promise<void> {
    /* nothing to do — static headers */
  }
}

/** Pick the strategy for a credential by its discriminator. */
export function authStrategyFor(cred: Credentials): AuthStrategy {
  switch (cred.kind) {
    case "bearer":
      return new BearerAuth(cred);
    case "header":
      return new HeaderAuth(cred);
    default:
      return new FormAuth(cred);
  }
}
