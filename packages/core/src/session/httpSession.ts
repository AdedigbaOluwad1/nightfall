import makeFetchCookie from "fetch-cookie";
import { CookieJar } from "tough-cookie";
import { bus } from "../events/bus.js";
import type { ScopeGate } from "../scope/gate.js";
import type { ScopeFile } from "../scope/schema.js";
import { type AuthStrategy, authStrategyFor } from "./auth.js";
import type { Session, SessionRequest, SessionResponse } from "./index.js";
import { RateLimiter } from "./rateLimiter.js";

/** A path that looks like a login endpoint (for redirect-to-login detection). */
const LOGIN_PATH = /login|sign[-_]?in/i;
/** Cap re-auths per session per run: beyond this it's a broken credential, not expiry. */
const MAX_REAUTHS = 3;

/** Tier 1: cookie-aware fetch. Logs in once per boundary, carries the jar. */
export class HttpSession implements Session {
  readonly tier = 1 as const;
  private readonly jar = new CookieJar();
  private readonly fetch = makeFetchCookie(fetch, this.jar);
  private loggedIn = false;
  /** Set once a credential is found for this boundary; drives auth + per-request headers. */
  private strategy?: AuthStrategy;
  /** Re-auths performed this run (guards against re-login loops). */
  private reauths = 0;

  /** True once a credentialed login has succeeded AND been verified. */
  get authenticated(): boolean {
    return this.loggedIn;
  }

  private readonly limiter: RateLimiter;

  constructor(
    private readonly scope: ScopeFile,
    private readonly gate: ScopeGate,
    private readonly boundary: string,
    limiter?: RateLimiter,
  ) {
    this.limiter = limiter ?? new RateLimiter(scope.maxRequestsPerSecond);
  }

  /** Route every outbound call through the gate — fail closed on a block. */
  private async fetchGated(url: string, init?: RequestInit): Promise<Response> {
    const decision = this.gate.check(url);
    if (!decision.allowed) {
      bus.emit("scope.blocked", { url, reason: decision.reason });
      throw new Error(`blocked by scope gate: ${decision.reason}`);
    }
    // Throttle only requests the gate lets through; a block is free and instant.
    await this.limiter.wait();
    return this.fetch(url, init);
  }

  private authHeaders(): Record<string, string> {
    return this.strategy?.authHeaders() ?? {};
  }

  private cred() {
    return this.scope.credentials.find((c) => c.boundary === this.boundary);
  }

  async login(): Promise<void> {
    if (this.loggedIn) return;
    const cred = this.cred();
    if (!cred) return; // unauthenticated session is valid

    this.strategy = authStrategyFor(cred);
    await this.strategy.authenticate(
      (url, init) => this.fetchGated(url, init),
      this.jar,
      this.scope.target,
    );

    // Do not claim authenticated on a hopeful POST — verify it.
    if (!(await this.verify())) {
      this.loggedIn = false;
      bus.emit("session.auth_failed", {
        boundary: this.boundary,
        tier: 1,
        reason: "login verification failed",
      });
      throw new Error(`login verification failed for boundary "${this.boundary}"`);
    }
    this.loggedIn = true;
    bus.emit("session.login", { boundary: this.boundary, tier: 1 });
  }

  /**
   * Probe whether the session carries working auth. Uses the credential's
   * verifyUrl/verifyContains when given; otherwise probes the TARGET (a
   * protected page), not the login page, and asserts we are not bounced to a
   * login screen (401/403 or a redirect to a login path).
   *
   * Deliberately does NOT treat a rendered password field as "logged out": a
   * server-rendered login page keeps showing its password input to
   * authenticated users, and legitimate pages (change-password, settings) carry
   * one too — that heuristic produced false auth failures. Give verifyContains
   * (or verifyUrl) for a strong positive signal on such apps.
   */
  async verify(): Promise<boolean> {
    const cred = this.cred();
    const probeUrl = cred?.kind === "form" && cred.verifyUrl ? cred.verifyUrl : this.scope.target;
    let res: Response;
    let body: string;
    try {
      res = await this.fetchGated(probeUrl, { headers: this.authHeaders() });
      body = await res.text();
    } catch (err) {
      // A hard scope block must propagate; anything else means "can't confirm".
      if (err instanceof Error && err.message.startsWith("blocked by scope gate")) throw err;
      return false;
    }
    if (this.bouncedToLogin(res)) return false;
    // A verifyContains, when provided, is the authoritative positive signal.
    if (cred?.kind === "form" && cred.verifyContains) return body.includes(cred.verifyContains);
    return true;
  }

  /** Clear "not authenticated" signals: an auth challenge or a redirect to login. */
  private bouncedToLogin(res: Response): boolean {
    if (res.status === 401 || res.status === 403) return true;
    try {
      if (res.redirected && LOGIN_PATH.test(new URL(res.url).pathname)) return true;
    } catch {
      /* no usable res.url — fall through */
    }
    return false;
  }

  async request(req: SessionRequest): Promise<SessionResponse> {
    const res = await this.doRequest(req);

    // Mid-run expiry recovery: only for an authenticated session, at most one
    // re-auth + one replay per request, and bounded per run. A block still throws.
    if (!this.loggedIn || !this.strategy) return res;
    if (!this.looksExpired(res)) return res;
    if (this.reauths >= MAX_REAUTHS) return res; // surface it; stop re-authing

    this.reauths++;
    try {
      await this.strategy.authenticate(
        (url, init) => this.fetchGated(url, init),
        this.jar,
        this.scope.target,
      );
      if (!(await this.verify())) throw new Error("re-auth verification failed");
    } catch (err) {
      if (err instanceof Error && err.message.startsWith("blocked by scope gate")) throw err;
      bus.emit("session.reauth_failed", {
        boundary: this.boundary,
        reason: err instanceof Error ? err.message : "unknown",
      });
      return res; // original failing response — do NOT retry blindly
    }
    bus.emit("session.reauth", { boundary: this.boundary });
    return this.doRequest(req); // replay once
  }

  /** The raw request, with auth headers merged (caller headers win on conflict). */
  private async doRequest(req: SessionRequest): Promise<SessionResponse> {
    const headers = { ...this.authHeaders(), ...(req.headers ?? {}) };
    const res = await this.fetchGated(req.url, {
      method: req.method ?? "GET",
      headers,
      body: req.body,
    });
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: await res.text(),
    };
  }

  private looksExpired(res: SessionResponse): boolean {
    // Only a 401 is an unambiguous "session dropped" signal. 403 is often a
    // genuine authz denial (not expiry), and a rendered password field appears
    // on legitimate authenticated pages — neither should force a re-auth.
    return res.status === 401;
  }

  async dispose(): Promise<void> {}
}
