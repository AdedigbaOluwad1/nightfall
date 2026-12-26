import type { ScopeGate } from "../scope/gate.js";
import type { ScopeFile } from "../scope/schema.js";
import { HttpSession } from "./httpSession.js";
import type { Session } from "./index.js";
import { RateLimiter } from "./rateLimiter.js";

/** How a manager builds one session for a boundary, sharing the given limiter. */
export type SessionFactory = (boundary: string, limiter: RateLimiter) => Session;

/**
 * Holds one logged-in session per identity (keyed by boundary) plus a shared
 * unauthenticated session. All sessions share ONE RateLimiter, so the
 * assessment's global max-rate holds across identities instead of each getting
 * its own budget.
 *
 * This is the foundation for the IDOR/BOLA diff oracle (Track C step 2): testing
 * "identity B can reach identity A's object" needs two real identities plus an
 * anonymous baseline, and here "as A / as B / as anon" is a one-liner.
 */
export class SessionManager {
  private readonly limiter: RateLimiter;
  private readonly cache = new Map<string, Session>();
  private anon?: Session;

  constructor(
    private readonly scope: ScopeFile,
    private readonly gate: ScopeGate,
    private readonly factory: SessionFactory = (boundary, limiter) =>
      new HttpSession(scope, gate, boundary, limiter),
    limiter?: RateLimiter,
  ) {
    this.limiter = limiter ?? new RateLimiter(scope.maxRequestsPerSecond);
  }

  /** Identity names available, from each credential's label (fallback: boundary). */
  labels(): string[] {
    return this.scope.credentials.map((c) => c.label ?? c.boundary);
  }

  /** Lazily build + log in the session for a label/boundary; cached by boundary. */
  async identity(label: string): Promise<Session> {
    const cred = this.scope.credentials.find(
      (c) => (c.label ?? c.boundary) === label || c.boundary === label,
    );
    if (!cred) throw new Error(`no credential for identity "${label}"`);
    let session = this.cache.get(cred.boundary);
    if (!session) {
      session = this.factory(cred.boundary, this.limiter);
      this.cache.set(cred.boundary, session);
      await session.login();
    }
    return session;
  }

  /** A credential-less session: carries no auth, shares the same throttle. */
  anonymous(): Session {
    if (!this.anon) this.anon = this.factory("__anon__", this.limiter);
    return this.anon;
  }

  async disposeAll(): Promise<void> {
    for (const session of this.cache.values()) await session.dispose();
    await this.anon?.dispose();
    this.cache.clear();
    this.anon = undefined;
  }
}
