import { type Browser, chromium, type Page } from "playwright";
import { CookieJar } from "tough-cookie";
import { bus } from "../events/bus.js";
import type { ScopeGate } from "../scope/gate.js";
import type { ScopeFile } from "../scope/schema.js";
import { authStrategyFor } from "./auth.js";
import type { Session, SessionRequest, SessionResponse } from "./index.js";
import { RateLimiter } from "./rateLimiter.js";

/**
 * Tier 2: real headless browser for JS-driven auth, SPA state, and proving an
 * XSS actually executes (screenshot = report evidence). Same interface as Tier 1.
 * Every navigation is gate-checked first. Isolated so a flaky run degrades gracefully.
 */
export class BrowserSession implements Session {
  readonly tier = 2 as const;
  private browser?: Browser;
  private page?: Page;
  private loggedIn = false;
  private readonly limiter: RateLimiter;
  /** Bearer/API-key headers to inject on every browser request (token scopes). */
  private extraHeaders?: Record<string, string>;

  /** True once a credentialed login has succeeded on this session. */
  get authenticated(): boolean {
    return this.loggedIn;
  }

  constructor(
    private readonly scope: ScopeFile,
    private readonly gate: ScopeGate,
    private readonly boundary: string,
    limiter?: RateLimiter,
  ) {
    this.limiter = limiter ?? new RateLimiter(scope.maxRequestsPerSecond);
  }

  private async ensure(): Promise<Page> {
    if (!this.page) {
      this.browser = await chromium.launch();
      this.page = await this.browser.newPage();
      // Enforce the gate at the browser level too: abort any out-of-scope request.
      await this.page.route("**/*", (route) => {
        const d = this.gate.check(route.request().url());
        if (d.allowed) return route.continue();
        bus.emit("scope.blocked", { url: route.request().url(), reason: d.reason });
        return route.abort();
      });
      // Carry bearer/API-key auth onto every browser request for token scopes.
      if (this.extraHeaders) await this.page.setExtraHTTPHeaders(this.extraHeaders);
    }
    return this.page;
  }

  /** Gate-checked + throttled fetch, for minting an OAuth2 token outside the browser. */
  private async fetchGated(url: string, init?: RequestInit): Promise<Response> {
    const decision = this.gate.check(url);
    if (!decision.allowed) {
      bus.emit("scope.blocked", { url, reason: decision.reason });
      throw new Error(`blocked by scope gate: ${decision.reason}`);
    }
    await this.limiter.wait();
    return fetch(url, init);
  }

  async login(): Promise<void> {
    const cred = this.scope.credentials.find((c) => c.boundary === this.boundary);
    if (!cred) return;

    // Token/header credentials: mint (OAuth2) if needed, then inject the auth
    // header on every browser request so Tier-2 escalation runs AUTHENTICATED
    // for token scopes (not just form logins). No browser launch here — the
    // header is applied lazily when the page is created (see ensure()).
    if (cred.kind !== "form") {
      const strategy = authStrategyFor(cred);
      await strategy.authenticate(
        (url, init) => this.fetchGated(url, init),
        new CookieJar(),
        this.scope.target,
      );
      const headers = strategy.authHeaders();
      if (Object.keys(headers).length > 0) this.extraHeaders = headers;
      this.loggedIn = true;
      bus.emit("session.login", { boundary: this.boundary, tier: 2 });
      return;
    }

    const page = await this.ensure();
    const d = this.gate.check(cred.loginUrl);
    if (!d.allowed) throw new Error(`login URL out of scope: ${d.reason}`);
    await this.limiter.wait();
    await page.goto(cred.loginUrl, { waitUntil: "domcontentloaded" });

    // JS-driven login: fill the first identity + password fields and submit.
    // Heuristic selectors so this generalises past any one lab's markup.
    const pass = page.locator('input[type="password"]').first();
    await pass.waitFor({ state: "visible", timeout: 10_000 });
    const identity = page
      .locator('input[type="email"], input[type="text"], input:not([type])')
      .first();
    await identity.fill(cred.username);
    await pass.fill(cred.password);

    const submit = page
      .locator(
        'button[type="submit"], input[type="submit"], #loginButton, button:has-text("Log in"), button:has-text("Login")',
      )
      .first();
    if (await submit.count()) {
      await submit.click();
    } else {
      await pass.press("Enter");
    }

    // Settle without letting a missing navigation throw.
    await page.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => undefined);
    this.loggedIn = true;
    bus.emit("session.login", { boundary: this.boundary, tier: 2 });
  }

  async request(req: SessionRequest): Promise<SessionResponse> {
    const page = await this.ensure();
    await this.limiter.wait();
    const res = await page.goto(req.url, { waitUntil: "networkidle" });
    return {
      status: res?.status() ?? 0,
      headers: res ? res.headers() : {},
      body: await page.content(),
    };
  }

  /** Capture the current rendered page — XSS-execution evidence for the report. */
  async screenshot(path: string): Promise<string | undefined> {
    if (!this.page) return undefined;
    await this.page.screenshot({ path, fullPage: true });
    return path;
  }

  async dispose(): Promise<void> {
    await this.browser?.close();
    this.browser = undefined;
    this.page = undefined;
  }
}
