import { describe, expect, it } from "vitest";
import { ScopeGate } from "../src/scope/gate.js";
import { ScopeFile } from "../src/scope/schema.js";
import { BrowserSession } from "../src/session/browserSession.js";

function scopeWith(cred: Record<string, unknown>) {
  return ScopeFile.parse({
    target: "http://localhost/",
    objective: "x",
    allow: { hosts: ["localhost"] },
    credentials: [cred],
  });
}

// These exercise only the non-form auth path, which never launches a browser
// (headers are applied lazily when a page is created), so no Playwright binary
// is needed. Regression for review #7: token scopes used to stay unauthenticated.
describe("BrowserSession token-auth (review #7)", () => {
  it("authenticates a header credential without a form login", async () => {
    const scope = scopeWith({ kind: "header", boundary: "api", headers: { "x-api-key": "k" } });
    const s = new BrowserSession(scope, new ScopeGate(scope), "api");
    await s.login();
    expect(s.authenticated).toBe(true);
    await s.dispose();
  });

  it("authenticates a static bearer credential with no network call", async () => {
    const scope = scopeWith({ kind: "bearer", boundary: "api", token: "t" });
    const s = new BrowserSession(scope, new ScopeGate(scope), "api");
    await s.login();
    expect(s.authenticated).toBe(true);
    await s.dispose();
  });

  it("stays unauthenticated when the boundary has no credential", async () => {
    const scope = scopeWith({ kind: "header", boundary: "api", headers: { "x-api-key": "k" } });
    const s = new BrowserSession(scope, new ScopeGate(scope), "other-boundary");
    await s.login();
    expect(s.authenticated).toBe(false);
    await s.dispose();
  });
});
