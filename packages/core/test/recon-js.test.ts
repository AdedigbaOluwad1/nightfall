import { afterEach, describe, expect, it } from "vitest";
import { bus } from "../src/events/bus.js";
import { extractApiPaths, recon } from "../src/recon/index.js";
import { ScopeGate } from "../src/scope/gate.js";
import { ScopeFile } from "../src/scope/schema.js";
import type { Session, SessionRequest, SessionResponse } from "../src/session/index.js";

const scope = ScopeFile.parse({
  target: "http://localhost:3000/",
  objective: "test",
  allow: { hosts: ["localhost"], paths: ["/"] },
});
const gate = new ScopeGate(scope);

const HTML = `<html><body><script src="/assets/app.js"></script></body></html>`;

// A minified-ish bundle mixing concrete API paths, parameterized templates, and
// noise that must be filtered (UI routes, static assets, off-origin URLs).
const JS = [
  'fetch("/front/installations")',
  'url="/front/admin/feature-flags"',
  "p=`/front/github-account/${e.id}/applications`",
  'q="/front/proxy/engine/v1/orgs/{owner}/job-engine/secrets"',
  'r="/front/proxy/engine/v1/repos/{owner}/{repository}/pulls"',
  'route("/ci-insights/jobs")', // UI route, no API signal -> dropped
  'import("/assets/chunk-abc.js")', // asset -> dropped
  'img="/static/logo.png"', // asset -> dropped
  'x="https://evil.com/front/leak"', // off-origin absolute -> not a leading-slash literal, dropped
].join(";");

class ScriptedSession implements Session {
  readonly tier = 1 as const;
  async login(): Promise<void> {}
  async request(req: SessionRequest): Promise<SessionResponse> {
    if (req.url.endsWith("/app.js")) {
      return { status: 200, headers: { "content-type": "application/javascript" }, body: JS };
    }
    return { status: 200, headers: { "content-type": "text/html" }, body: HTML };
  }
  async dispose(): Promise<void> {}
}

afterEach(() => bus.clearListeners());

describe("recon — JS bundle endpoint mining", () => {
  it("mines concrete endpoints and parameterized templates, dropping noise", async () => {
    const result = await recon(new ScriptedSession(), gate, scope);
    const urls = result.endpoints.map((e) => e.url);

    // Concrete, directly-requestable paths land in the probeable endpoint set.
    expect(urls).toContain("http://localhost:3000/front/installations");
    expect(urls).toContain("http://localhost:3000/front/admin/feature-flags");

    // Templates are kept separate, with placeholders preserved for the human/authz phase.
    expect(result.apiTemplates).toContain(
      "http://localhost:3000/front/proxy/engine/v1/orgs/{owner}/job-engine/secrets",
    );
    expect(result.apiTemplates).toContain(
      "http://localhost:3000/front/proxy/engine/v1/repos/{owner}/{repository}/pulls",
    );
    expect(result.apiTemplates).toContain(
      "http://localhost:3000/front/github-account/${e.id}/applications",
    );

    // A raw template must never leak into probe targets.
    for (const e of result.endpoints) {
      expect(e.url).not.toContain("{");
      expect(e.url).not.toContain("$");
    }

    // UI routes, static assets, and off-origin URLs are dropped everywhere.
    const all = [...urls, ...result.apiTemplates].join(" ");
    expect(all).not.toContain("ci-insights");
    expect(all).not.toContain("chunk-abc");
    expect(all).not.toContain("logo.png");
    expect(all).not.toContain("evil.com");
  });

  it("extractApiPaths splits concrete vs template and filters non-API literals", () => {
    const { concrete, templates } = extractApiPaths(JS);
    expect(concrete).toContain("/front/installations");
    expect(concrete).toContain("/front/admin/feature-flags");
    expect(templates).toContain("/front/proxy/engine/v1/orgs/{owner}/job-engine/secrets");
    expect(templates).toContain("/front/github-account/${e.id}/applications");

    expect(concrete).not.toContain("/ci-insights/jobs");
    const everything = [...concrete, ...templates];
    expect(everything.some((p) => p.includes(".js") || p.includes(".png"))).toBe(false);
    expect(everything.some((p) => p.includes("evil.com"))).toBe(false);
  });
});
