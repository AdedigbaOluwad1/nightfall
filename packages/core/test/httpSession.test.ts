import { afterEach, describe, expect, it, vi } from "vitest";
import { bus } from "../src/events/bus.js";
import { ScopeGate } from "../src/scope/gate.js";
import { ScopeFile } from "../src/scope/schema.js";
import { HttpSession } from "../src/session/httpSession.js";

const TARGET = "http://localhost/";
const LOGIN = "http://localhost/login";
const DO_LOGIN = "http://localhost/do-login";
const PROTECTED = "http://localhost/protected";
const FORM =
  `<form action="${DO_LOGIN}" method="post">` +
  '<input name="username" type="text">' +
  '<input name="password" type="password"></form>';
const DASH = "<h1>Dashboard</h1> you are in";

function scopeWithForm() {
  return ScopeFile.parse({
    target: TARGET,
    objective: "x",
    allow: { hosts: ["localhost"], paths: ["/"] },
    // High rate so the real-clock throttle doesn't slow these multi-request flows.
    maxRequestsPerSecond: 1000,
    credentials: [
      { kind: "form", boundary: "main", loginUrl: LOGIN, username: "alice", password: "s3cret-PW" },
    ],
  });
}

function r(body: string, status = 200) {
  return new Response(body, { status });
}
const method = (init?: RequestInit) => (init?.method ?? "GET").toUpperCase();

type Handler = (url: string, init: RequestInit | undefined) => Response;
function stub(handler: Handler) {
  vi.stubGlobal(
    "fetch",
    vi.fn((input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      return Promise.resolve(handler(url, init));
    }),
  );
}

function capture() {
  const events: { name: string; data: unknown }[] = [];
  const off = bus.onAny((name, data) => {
    events.push({ name: String(name), data });
  });
  return { events, off };
}

function session() {
  const scope = scopeWithForm();
  return new HttpSession(scope, new ScopeGate(scope), "main");
}

afterEach(() => vi.unstubAllGlobals());

describe("HttpSession.verify — login is confirmed, not assumed", () => {
  it("confirms a successful login (target reachable) and marks authenticated", async () => {
    let authed = false;
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") {
        authed = true;
        return r("ok");
      }
      if (url === LOGIN) return r(FORM);
      if (url === TARGET) return authed ? r(DASH) : r("login required", 401);
      return r("");
    });
    const s = session();
    const { events, off } = capture();
    await s.login();
    off();
    expect(s.authenticated).toBe(true);
    expect(events.some((e) => e.name === "session.login")).toBe(true);
  });

  it("refuses to claim auth when the target still bounces to a 401", async () => {
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") return r("ok"); // 'ok' but no real session
      if (url === LOGIN) return r(FORM);
      if (url === TARGET) return r("login required", 401); // still unauthenticated
      return r("");
    });
    const s = session();
    const { events, off } = capture();
    await expect(s.login()).rejects.toThrow(/verification failed/);
    off();
    expect(s.authenticated).toBe(false);
    expect(events.some((e) => e.name === "session.auth_failed")).toBe(true);
  });

  it("does NOT fail verification just because the page renders a password field", async () => {
    // Regression guard (review finding #1/#5): an authenticated target page that
    // still contains an <input type=password> must verify as authenticated.
    let authed = false;
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") {
        authed = true;
        return r("ok");
      }
      if (url === LOGIN) return r(FORM);
      // target, when authed, is a dashboard that happens to embed a change-password form
      if (url === TARGET) return authed ? r(`${DASH}${FORM}`) : r("login required", 401);
      return r("");
    });
    const s = session();
    await s.login();
    expect(s.authenticated).toBe(true);
  });
});

describe("HttpSession re-auth — survive mid-run expiry", () => {
  it("re-authenticates on a 401 and replays the request once", async () => {
    let authed = false;
    let hits = 0;
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") {
        authed = true;
        return r("ok");
      }
      if (url === LOGIN) return r(FORM);
      if (url === TARGET) return authed ? r(DASH) : r("login required", 401);
      if (url === PROTECTED) {
        hits++;
        return hits === 1 ? r("nope", 401) : r("secret data");
      }
      return r("");
    });
    const s = session();
    await s.login();
    const { events, off } = capture();
    const res = await s.request({ url: PROTECTED });
    off();
    expect(res.status).toBe(200);
    expect(res.body).toContain("secret data");
    expect(events.some((e) => e.name === "session.reauth")).toBe(true);
  });

  it("returns the original failing response when re-auth cannot verify", async () => {
    let expired = false;
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") return r("ok");
      if (url === LOGIN) return r(FORM);
      if (url === TARGET) return expired ? r("login required", 401) : r(DASH);
      if (url === PROTECTED) return r("nope", 401);
      return r("");
    });
    const s = session();
    await s.login(); // succeeds (not expired yet)
    expired = true;
    const { events, off } = capture();
    const res = await s.request({ url: PROTECTED });
    off();
    expect(res.status).toBe(401); // original response surfaced, not retried blindly
    expect(events.some((e) => e.name === "session.reauth_failed")).toBe(true);
  });

  it("stops re-authing after the per-run cap (no infinite loop)", async () => {
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") return r("ok");
      if (url === LOGIN) return r(FORM);
      if (url === TARGET) return r(DASH); // re-auth verifies OK...
      if (url === PROTECTED) return r("nope", 401); // ...but resource stays 401
      return r("");
    });
    const s = session();
    await s.login();
    const { events, off } = capture();
    for (let i = 0; i < 6; i++) await s.request({ url: PROTECTED });
    off();
    const reauths = events.filter((e) => e.name === "session.reauth").length;
    expect(reauths).toBeLessThanOrEqual(3); // MAX_REAUTHS cap honored
  });
});

describe("HttpSession redaction — secrets never hit the event bus", () => {
  it("emits no event containing the password or username during a full login", async () => {
    let authed = false;
    stub((url, init) => {
      if (url === DO_LOGIN && method(init) === "POST") {
        authed = true;
        return r("ok");
      }
      if (url === LOGIN) return r(FORM);
      if (url === TARGET) return authed ? r(DASH) : r("login required", 401);
      return r("");
    });
    const s = session();
    const { events, off } = capture();
    await s.login();
    off();
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain("s3cret-PW");
    expect(serialized).not.toContain("alice");
  });
});
