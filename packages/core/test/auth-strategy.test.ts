import { CookieJar } from "tough-cookie";
import { describe, expect, it } from "vitest";
import { ScopeFile } from "../src/scope/schema.js";
import {
  type AuthStrategy,
  authStrategyFor,
  BearerAuth,
  FormAuth,
  type GatedFetch,
  HeaderAuth,
} from "../src/session/auth.js";

/** Record every gated call and reply with a scripted Response. */
function recorder(reply: (url: string, init?: RequestInit) => Response) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fetchGated: GatedFetch = async (url, init) => {
    calls.push({ url, init });
    return reply(url, init);
  };
  return { calls, fetchGated };
}

describe("schema — credential backward compatibility", () => {
  it("defaults a kind-less credential to a form credential", () => {
    const scope = ScopeFile.parse({
      target: "http://localhost/",
      objective: "x",
      allow: { hosts: ["localhost"] },
      credentials: [
        { boundary: "main", loginUrl: "http://localhost/login", username: "a", password: "b" },
      ],
    });
    const cred = scope.credentials[0];
    expect(cred?.kind).toBe("form");
    expect(authStrategyFor(cred!).kind).toBe("form");
  });

  it("parses bearer and header credentials with their defaults", () => {
    const scope = ScopeFile.parse({
      target: "http://localhost/",
      objective: "x",
      allow: { hosts: ["localhost"] },
      credentials: [
        { kind: "bearer", boundary: "api", token: "t" },
        { kind: "header", boundary: "key", headers: { "x-api-key": "k" } },
      ],
    });
    const bearer = scope.credentials[0];
    expect(bearer?.kind === "bearer" && bearer.headerName).toBe("authorization");
    expect(bearer?.kind === "bearer" && bearer.headerPrefix).toBe("Bearer ");
  });
});

describe("HeaderAuth", () => {
  it("injects the configured headers verbatim and needs no network", async () => {
    const strat: AuthStrategy = new HeaderAuth({
      kind: "header",
      boundary: "k",
      headers: { "x-api-key": "secret", "x-tenant": "42" },
    });
    const { calls, fetchGated } = recorder(() => new Response("", { status: 200 }));
    await strat.authenticate(fetchGated, new CookieJar(), "http://localhost/");
    expect(calls).toHaveLength(0);
    expect(strat.authHeaders()).toEqual({ "x-api-key": "secret", "x-tenant": "42" });
  });
});

describe("BearerAuth", () => {
  it("uses a static token without any network call", async () => {
    const b = new BearerAuth({
      kind: "bearer",
      boundary: "api",
      token: "abc",
      headerName: "authorization",
      headerPrefix: "Bearer ",
    });
    const { calls, fetchGated } = recorder(() => new Response("", { status: 200 }));
    await b.authenticate(fetchGated, new CookieJar(), "http://localhost/");
    expect(calls).toHaveLength(0);
    expect(b.authHeaders()).toEqual({ authorization: "Bearer abc" });
  });

  it("mints a token from tokenUrl (client-credentials) and caches it", async () => {
    const { calls, fetchGated } = recorder(
      () =>
        new Response(JSON.stringify({ access_token: "minted", expires_in: 3600 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const b = new BearerAuth({
      kind: "bearer",
      boundary: "api",
      tokenUrl: "http://localhost/oauth/token",
      clientId: "cid",
      clientSecret: "csec",
      headerName: "authorization",
      headerPrefix: "Bearer ",
    });
    await b.authenticate(fetchGated, new CookieJar(), "http://localhost/");
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("http://localhost/oauth/token");
    const body = String(calls[0]?.init?.body);
    expect(body).toContain("grant_type=client_credentials");
    expect(body).toContain("client_id=cid");
    expect(b.authHeaders()).toEqual({ authorization: "Bearer minted" });

    // second authenticate() reuses the cached token (no new network call)
    await b.authenticate(fetchGated, new CookieJar(), "http://localhost/");
    expect(calls).toHaveLength(1);
  });
});

describe("FormAuth", () => {
  it("reads real field names + CSRF from the form and posts to its action", async () => {
    const loginHtml =
      '<form action="/do-login" method="post">' +
      '<input name="user_name" type="text">' +
      '<input name="pwd" type="password">' +
      '<input name="csrf" type="hidden" value="tok123">' +
      "</form>";
    const { calls, fetchGated } = recorder((_url, init) =>
      !init || !init.method || init.method === "GET"
        ? new Response(loginHtml, { status: 200 })
        : new Response("ok", { status: 200 }),
    );
    const fa = new FormAuth({
      kind: "form",
      boundary: "main",
      loginUrl: "http://localhost/login",
      username: "alice",
      password: "s3cret",
    });
    await fa.authenticate(fetchGated, new CookieJar(), "http://localhost/");

    expect(calls).toHaveLength(2); // GET form, then POST
    expect(calls[0]?.url).toBe("http://localhost/login");
    expect(calls[1]?.url).toBe("http://localhost/do-login"); // action resolved against loginUrl
    const body = String(calls[1]?.init?.body);
    expect(body).toContain("user_name=alice"); // real field name used
    expect(body).toContain("pwd=s3cret");
    expect(body).toContain("csrf=tok123"); // hidden token carried verbatim
    expect(fa.authHeaders()).toEqual({}); // cookie auth adds no per-request headers
  });
});
