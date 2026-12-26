import { describe, expect, it } from "vitest";
import { ScopeGate } from "../src/scope/gate.js";
import { ScopeFile } from "../src/scope/schema.js";
import type { Session } from "../src/session/index.js";
import { SessionManager } from "../src/session/manager.js";
import type { RateLimiter } from "../src/session/rateLimiter.js";

/** A no-network fake session that records its login count and shared limiter. */
function fakeSession(boundary: string, limiter: RateLimiter) {
  return {
    tier: 1 as const,
    boundary,
    limiter,
    loginCount: 0,
    authenticated: false,
    async login() {
      this.loginCount++;
      this.authenticated = boundary !== "__anon__";
    },
    async request() {
      return { status: 200, headers: {}, body: "" };
    },
    async dispose() {},
  };
}
type Fake = ReturnType<typeof fakeSession>;

const scope = ScopeFile.parse({
  target: "http://localhost/",
  objective: "x",
  allow: { hosts: ["localhost"] },
  credentials: [
    {
      kind: "form",
      boundary: "b-victim",
      label: "victim",
      loginUrl: "http://localhost/login",
      username: "a",
      password: "a",
    },
    { kind: "bearer", boundary: "b-attacker", label: "attacker", token: "t" },
  ],
});
const gate = new ScopeGate(scope);

function mgr() {
  const built: Fake[] = [];
  const m = new SessionManager(scope, gate, (boundary, limiter) => {
    const s = fakeSession(boundary, limiter);
    built.push(s);
    return s as unknown as Session;
  });
  return { m, built };
}

describe("SessionManager — multi-identity foundation for IDOR/BOLA", () => {
  it("lists identity labels from credentials", () => {
    expect(mgr().m.labels()).toEqual(["victim", "attacker"]);
  });

  it("builds + logs in distinct sessions per identity and caches them", async () => {
    const { m, built } = mgr();
    const a = await m.identity("victim");
    const a2 = await m.identity("victim");
    const b = await m.identity("attacker");
    expect(a).toBe(a2); // cached — one login
    expect(a).not.toBe(b); // distinct identities
    expect((a as unknown as Fake).loginCount).toBe(1);
    expect((b as unknown as Fake).authenticated).toBe(true);
    expect(built.length).toBe(2);
  });

  it("resolves an identity by boundary as well as by label", async () => {
    const { m } = mgr();
    expect(await m.identity("victim")).toBe(await m.identity("b-victim"));
  });

  it("anonymous() is credential-less, cached, and never authenticated", () => {
    const { m } = mgr();
    const anon = m.anonymous();
    expect(m.anonymous()).toBe(anon); // cached
    expect((anon as unknown as Fake).boundary).toBe("__anon__");
    expect((anon as unknown as Fake).authenticated).toBe(false);
  });

  it("shares ONE RateLimiter across every identity and the anon session", async () => {
    const { m, built } = mgr();
    await m.identity("victim");
    await m.identity("attacker");
    const anon = m.anonymous() as unknown as Fake;
    const limiters = new Set([...built.map((s) => s.limiter), anon.limiter]);
    expect(limiters.size).toBe(1);
  });

  it("throws for an unknown identity", async () => {
    await expect(mgr().m.identity("ghost")).rejects.toThrow(/no credential/);
  });
});
