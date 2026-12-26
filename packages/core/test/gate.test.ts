import { describe, expect, it } from "vitest";
import { ScopeGate } from "../src/scope/gate.js";
import { ScopeFile } from "../src/scope/schema.js";

const scope = ScopeFile.parse({
  target: "http://localhost:3000/",
  objective: "test",
  allow: { hosts: ["localhost"], paths: ["/app"] },
  deny: { paths: ["/app/admin/delete"] },
});
const gate = new ScopeGate(scope);

describe("ScopeGate — deny by default", () => {
  it("allows an in-scope host + path", () => {
    expect(gate.check("http://localhost:3000/app/x").allowed).toBe(true);
  });
  it("blocks an out-of-scope host", () => {
    expect(gate.check("http://evil.com/app").allowed).toBe(false);
  });
  it("blocks a path outside the allow prefix", () => {
    expect(gate.check("http://localhost:3000/other").allowed).toBe(false);
  });
  it("blocks an explicitly denied path even under an allow prefix", () => {
    expect(gate.check("http://localhost:3000/app/admin/delete").allowed).toBe(false);
  });
  it("blocks an unparseable URL", () => {
    expect(gate.check("not a url").allowed).toBe(false);
  });
  it("does not let an allow prefix leak to a sibling route", () => {
    // "/app" must not allow "/application" — prefixes are route boundaries.
    const pathScoped = ScopeFile.parse({
      target: "http://localhost:3000/",
      objective: "test",
      allow: { hosts: ["localhost"], paths: ["/app"] },
    });
    const g = new ScopeGate(pathScoped);
    expect(g.check("http://localhost:3000/app").allowed).toBe(true);
    expect(g.check("http://localhost:3000/app/x").allowed).toBe(true);
    expect(g.check("http://localhost:3000/application").allowed).toBe(false);
  });
  it("deny is raw-prefix (fail-closed): a deny prefix also blocks sibling routes", () => {
    // Deny errs toward blocking MORE. deny "/admin" must also fence off
    // "/admin-backup" and "/administrator" — the operator excluded that region.
    // (This intentionally over-blocks: deny "/logout" also catches "/logouts".
    // In a deny-by-default gate that is the safe direction.)
    const g = ScopeFile.parse({
      target: "http://localhost:3000/",
      objective: "test",
      allow: { hosts: ["localhost"], paths: ["/"] },
      deny: { paths: ["/admin"] },
    });
    const gate2 = new ScopeGate(g);
    expect(gate2.check("http://localhost:3000/admin").allowed).toBe(false);
    expect(gate2.check("http://localhost:3000/admin/users").allowed).toBe(false);
    expect(gate2.check("http://localhost:3000/admin-backup").allowed).toBe(false);
    expect(gate2.check("http://localhost:3000/administrator").allowed).toBe(false);
    // A genuinely different top-level route is still reachable.
    expect(gate2.check("http://localhost:3000/public").allowed).toBe(true);
  });

  it("keeps the ALLOW side segment-aware (no scope leak to a sibling route)", () => {
    // allow "/app" must still NOT allow "/application" — allow stays precise even
    // though deny is now raw-prefix.
    const g = ScopeFile.parse({
      target: "http://localhost:3000/",
      objective: "test",
      allow: { hosts: ["localhost"], paths: ["/app"] },
    });
    const gate2 = new ScopeGate(g);
    expect(gate2.check("http://localhost:3000/app").allowed).toBe(true);
    expect(gate2.check("http://localhost:3000/application").allowed).toBe(false);
  });
  // TODO(R3): add adversarial cases — encoded hosts, path traversal (/app/../admin),
  // case tricks, userinfo@host confusion, SSRF-style redirects.
});
