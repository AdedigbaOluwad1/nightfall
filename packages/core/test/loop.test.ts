import { afterEach, describe, expect, it } from "vitest";
import { observePii } from "../src/analysis/observe.js";
import { bus } from "../src/events/bus.js";
import type { Finding } from "../src/evidence/models.js";
import type { Gateway } from "../src/gateway/bifrostClient.js";
import { type LoopDeps, runLoop } from "../src/loop/agent.js";
import { ScopeGate } from "../src/scope/gate.js";
import { ScopeFile } from "../src/scope/schema.js";
import type { Session, SessionResponse } from "../src/session/index.js";

const scope = ScopeFile.parse({
  target: "http://localhost:3000/",
  objective: "Reach the admin dashboard",
  allow: { hosts: ["localhost"], paths: ["/"] },
  maxSteps: 5,
  budgetUsd: 0.01,
});
const gate = new ScopeGate(scope);
const gateway = {} as Gateway; // unused when deps are injected

class FakeSession implements Session {
  readonly tier = 1 as const;
  async login(): Promise<void> {}
  async request(): Promise<SessionResponse> {
    return { status: 200, headers: {}, body: "" };
  }
  async dispose(): Promise<void> {}
}

class FakeTier2Session implements Session {
  readonly tier = 2 as const;
  async login(): Promise<void> {}
  async request(): Promise<SessionResponse> {
    return { status: 200, headers: {}, body: "" };
  }
  async dispose(): Promise<void> {}
}

function baseDeps(over: Partial<LoopDeps>): Partial<LoopDeps> {
  return {
    session: new FakeSession(),
    recon: async () => ({ fingerprints: [], endpoints: [], apiTemplates: [] }),
    hypothesize: async () => [],
    escalate: async () => undefined,
    record: () => {},
    maxRetries: 2,
    ...over,
  };
}

afterEach(() => bus.clearListeners());

describe("runLoop — the decide/recover loop", () => {
  it("records a PII exposure once per URL, with masked samples, keeping category severity when authenticated", async () => {
    const findings: Finding[] = [];
    const url = "http://localhost:3000/api/users";

    await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        hypothesize: async () => [],
        attempt: async () => {
          // Stand in for an authenticated response carrying PII; reported twice
          // on the same URL to prove per-URL de-duplication.
          const body = JSON.stringify({
            data: [{ user: { meta: { email: "jane@example.com" } } }],
          });
          observePii(url, body, "application/json", true);
          observePii(url, JSON.stringify({ email: "jane@example.com" }), "application/json", true);
          return { ok: false, note: "n/a", applicable: true };
        },
        record: (f) => findings.push(f),
      }),
    );

    const pii = findings.filter((f) => f.title.startsWith("PII exposure"));
    expect(pii).toHaveLength(1); // deduped per URL despite two reports
    expect(pii[0]?.title).toMatch(/email/);
    expect(pii[0]?.title).toMatch(/authenticated/);
    expect(pii[0]?.severity).toBe("medium"); // category baseline under auth
    expect(JSON.stringify(pii[0]?.evidence)).not.toContain("jane@example.com"); // masked
  });

  it("escalates an unauthenticated PII exposure above its category baseline", async () => {
    const findings: Finding[] = [];
    const url = "http://localhost:3000/api/users";

    await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        hypothesize: async () => [],
        attempt: async () => {
          const body = JSON.stringify({ email: "jane@example.com" });
          // Seen first behind auth (medium), then WITHOUT auth: the
          // unauthenticated sighting must win and escalate to high.
          observePii(url, body, "application/json", true);
          observePii(url, body, "application/json", false);
          return { ok: false, note: "n/a", applicable: true };
        },
        record: (f) => findings.push(f),
      }),
    );

    const pii = findings.filter((f) => f.title.startsWith("PII exposure"));
    expect(pii).toHaveLength(1); // still one finding for the URL
    expect(pii[0]?.title).toMatch(/UNAUTHENTICATED/);
    expect(pii[0]?.severity).toBe("high"); // medium escalated by the unauth context
  });

  it("recovers from a failed attempt and reaches the objective without a human", async () => {
    const decisions: string[] = [];
    bus.on("exploit.interpret", (e) => {
      decisions.push(e.decision);
    });
    const findings: Finding[] = [];
    let call = 0;

    const state = await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        attempt: async () => {
          call++;
          return call === 1
            ? { ok: false, note: "flaky", transient: true, applicable: true }
            : {
                ok: true,
                note: "admin reached",
                applicable: true,
                // Two independent signals clear the confirmation bar.
                signals: ["objective-token:admin", "reachable-200"],
              };
        },
        record: (f) => findings.push(f),
      }),
    );

    expect(decisions).toContain("retry"); // it chose to recover
    expect(decisions).toContain("confirm"); // and the corroborated hit confirmed
    expect(state.objectiveReached).toBe(true);
    expect(state.findings).toBe(1);
    expect(findings).toHaveLength(1);
    expect(call).toBe(2); // failed once, then succeeded
  });

  it("does NOT confirm a single-signal positive when it cannot corroborate (decoy-resistant)", async () => {
    const findings: Finding[] = [];
    const decisions: string[] = [];
    bus.on("exploit.interpret", (e) => {
      decisions.push(e.decision);
    });

    const state = await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        // Always positive, but only ever one signal, and no Tier-2 to escalate to.
        escalate: async () => undefined,
        attempt: async () => ({
          ok: true,
          note: "lone noisy match",
          applicable: true,
          signals: ["single-signal"],
        }),
        record: (f) => findings.push(f),
      }),
    );

    // The lone signal never clears the confirmation bar: it is escalated for a
    // second signal, none arrives (no Tier-2 session), and it is dropped — never
    // recorded. (The pure single-signal → abandon decision is unit-tested in
    // interpret.test.ts; here the guarantee is behavioral: no confirmed finding.)
    expect(decisions).not.toContain("confirm");
    expect(state.objectiveReached).toBe(false);
    expect(state.findings).toBe(0);
    expect(findings).toHaveLength(0);
  });

  it("escalates a single-signal positive to Tier 2, and confirms once a second signal corroborates", async () => {
    const findings: Finding[] = [];
    const decisions: string[] = [];
    bus.on("exploit.interpret", (e) => {
      decisions.push(e.decision);
    });

    const state = await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        escalate: async () => new FakeTier2Session(),
        attempt: async (session) =>
          session.tier === 2
            ? {
                ok: true,
                note: "corroborated on render",
                applicable: true,
                signals: ["marker-reflected-unescaped", "rendered-on-tier-2"],
              }
            : { ok: true, note: "single signal", applicable: true, signals: ["one"] },
        record: (f) => findings.push(f),
      }),
    );

    expect(decisions).toContain("escalate");
    expect(decisions).toContain("confirm");
    expect(state.objectiveReached).toBe(true);
    expect(findings).toHaveLength(1);
  });

  it("lets EVERY single-signal item escalate, not just the first (review #2)", async () => {
    // Regression: escalation used to be gated by one global flag, so only the
    // first lead that wanted Tier-2 got it; later single-signal positives were
    // abandoned without corroboration. Each item should escalate on its own.
    const tier2Techniques: string[] = [];
    await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        recon: async () => ({
          fingerprints: [{ component: "express", version: "4.18.2" }],
          endpoints: [],
          apiTemplates: [],
        }),
        hypothesize: async () => [
          { technique: "alpha", rationale: "" },
          { technique: "beta", rationale: "" },
        ],
        escalate: async () => new FakeTier2Session(),
        attempt: async (session, technique) => {
          if (session.tier === 2) {
            tier2Techniques.push(technique);
            return { ok: true, note: "still one", applicable: true, signals: ["one"] };
          }
          if (technique === "access-probe") {
            return { ok: false, note: "n/a", applicable: false };
          }
          return { ok: true, note: "single", applicable: true, signals: ["one"] };
        },
        record: () => {},
      }),
    );
    expect(tier2Techniques).toContain("alpha");
    expect(tier2Techniques).toContain("beta"); // the second lead escalated too
  });

  it("drives each technique across every discovered surface, de-duped by surface and capped", async () => {
    const wide = ScopeFile.parse({
      target: "http://localhost:3000/",
      objective: "find a bug",
      allow: { hosts: ["localhost"], paths: ["/"] },
      maxSteps: 100,
      budgetUsd: 1,
    });
    const ep = (url: string, hasParams = true) => ({ url, method: "GET" as const, hasParams });
    const attempted: string[] = [];

    await runLoop(
      wide,
      new ScopeGate(wide),
      gateway,
      baseDeps({
        recon: async () => ({
          fingerprints: [{ component: "express", version: "4.18.2" }],
          endpoints: [
            ep("http://localhost:3000/search?q=a"),
            ep("http://localhost:3000/search?q=b"), // same surface as ?q=a
            ep("http://localhost:3000/users/1"),
            ep("http://localhost:3000/users/2"), // same surface as /users/1
            ep("http://localhost:3000/profile"),
          ],
          apiTemplates: [],
        }),
        hypothesize: async () => [{ technique: "reflected xss", rationale: "" }],
        attempt: async (_s, _t, opts) => {
          attempted.push(opts.url);
          return { ok: false, note: "no signal", applicable: true };
        },
      }),
    );

    const xssTargets = new Set(attempted);
    // Fanned out beyond a single endpoint...
    expect(xssTargets.size).toBeGreaterThan(1);
    // ...but collapsed query-only and numeric-id duplicates to one surface each.
    expect(xssTargets.has("http://localhost:3000/search?q=a")).toBe(true);
    expect(xssTargets.has("http://localhost:3000/search?q=b")).toBe(false);
    expect(xssTargets.has("http://localhost:3000/users/1")).toBe(true);
    expect(xssTargets.has("http://localhost:3000/users/2")).toBe(false);
    // Real discovered endpoints are driven (not just the bare root).
    expect(xssTargets.has("http://localhost:3000/profile")).toBe(true);
  });

  it("halts a deliberately stuck run at the step cap — no crash, no infinite loop", async () => {
    const state = await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        maxRetries: Number.MAX_SAFE_INTEGER, // never give up voluntarily
        attempt: async () => ({ ok: false, note: "stuck", transient: true, applicable: true }),
      }),
    );

    expect(state.steps).toBe(scope.maxSteps); // the cap stopped it
    expect(state.objectiveReached).toBe(false);
    expect(state.findings).toBe(0);
  });

  it("recon mode records observations and never fires an attempt", async () => {
    const reconScope = ScopeFile.parse({
      target: "http://localhost:3000/",
      objective: "map the surface",
      allow: { hosts: ["localhost"], paths: ["/"] },
      mode: "recon",
    });
    const findings: Finding[] = [];

    const state = await runLoop(
      reconScope,
      new ScopeGate(reconScope),
      gateway,
      baseDeps({
        recon: async () => ({
          fingerprints: [{ component: "nginx", version: "1.25" }],
          endpoints: [{ url: "http://localhost:3000/login", method: "POST", hasParams: true }],
          apiTemplates: [],
        }),
        hypothesize: async () => {
          throw new Error("hypothesis must not run in recon mode");
        },
        attempt: async () => {
          throw new Error("attempt must not run in recon mode");
        },
        record: (f) => findings.push(f),
      }),
    );

    expect(state.steps).toBe(0); // no attempt steps spent
    expect(state.objectiveReached).toBe(false);
    // one fingerprint finding + one endpoint-inventory finding
    expect(findings.map((f) => f.severity)).toEqual(["info", "info"]);
    expect(findings[0]?.title).toContain("nginx");
    expect(findings[1]?.title).toContain("Endpoint inventory");
  });

  it("halts when the budget cap is reached before spending steps", async () => {
    const state = await runLoop(
      scope,
      gate,
      gateway,
      baseDeps({
        recon: async () => ({
          fingerprints: [{ component: "nginx", version: "1.0" }],
          endpoints: [],
          apiTemplates: [],
        }),
        hypothesize: async () => {
          bus.emit("gateway.call", {
            step: "exploit_reason",
            model: "x",
            costUsd: 1,
            cacheHit: false,
          });
          return [];
        },
        attempt: async () => {
          throw new Error("attempt must not run once the budget is blown");
        },
      }),
    );

    expect(state.costUsd).toBeGreaterThanOrEqual(scope.budgetUsd);
    expect(state.steps).toBe(0);
  });
});
