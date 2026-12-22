import * as cheerio from "cheerio";
import { execa } from "execa";
import { observePii } from "../analysis/observe.js";
import { bus } from "../events/bus.js";
import type { ScopeGate } from "../scope/gate.js";
import type { ScopeFile } from "../scope/schema.js";
import type { Session } from "../session/index.js";
import {
  type Fingerprint,
  mergeFingerprints,
  type ProbeResponse,
  parseFingerprints,
} from "./fingerprint.js";

export type { Fingerprint } from "./fingerprint.js";

export interface ReconEndpoint {
  url: string;
  method: "GET" | "POST";
  hasParams: boolean;
}

export interface ReconResult {
  fingerprints: Fingerprint[];
  endpoints: ReconEndpoint[];
  /**
   * Parameterized API route templates mined from JS bundles (e.g.
   * `/front/orgs/{owner}/secrets`). Kept apart from `endpoints` because the
   * placeholders make them non-requestable as-is — they are the map for the
   * authenticated authz phase, not probe targets.
   */
  apiTemplates: string[];
}

/**
 * Bounds so a cold run never crawls forever. A single-page app spends almost
 * all its links on JS/CSS bundles, and the API surface we care about lives
 * inside those bundles — too low a cap exhausts the crawl on assets before the
 * main bundle is ever fetched, so this is set well above the old handful.
 */
const CRAWL_LIMIT = 40;

/** Upper bound on route literals mined from JS, so a huge bundle can't flood. */
const API_PATH_CAP = 500;

/** Low-noise discovery paths worth a direct look (all still gate-checked). */
const KNOWN_PATHS = ["/", "/robots.txt", "/login", "/admin", "/sitemap.xml"];

/**
 * Crawl the in-scope surface through `session` (so a SPA served over the Tier-2
 * browser fingerprints the same way raw HTTP does), fingerprint the stack, and
 * opportunistically enrich with real tools. Every outbound touch is gated: the
 * session gates its own requests, and tool shell-outs are gate-checked here.
 */
export async function recon(
  session: Session,
  gate: ScopeGate,
  scope: ScopeFile,
): Promise<ReconResult> {
  const origin = new URL(scope.target).origin;
  const fingerprints: Fingerprint[] = [];
  const endpoints = new Map<string, ReconEndpoint>();
  const apiTemplates = new Set<string>();
  const visited = new Set<string>();
  const queue: string[] = [];

  const enqueue = (raw: string) => {
    let url: string;
    try {
      url = new URL(raw, scope.target).toString();
    } catch {
      return;
    }
    if (new URL(url).origin !== origin) return; // stay on-origin; gate is the hard stop
    if (!gate.check(url).allowed) return;
    const key = url.split("#")[0] ?? url;
    if (!visited.has(key) && !queue.includes(key) && queue.length + visited.size < CRAWL_LIMIT) {
      queue.push(key);
    }
  };

  for (const p of KNOWN_PATHS) enqueue(origin + p);
  // Seed from every in-scope path prefix too, so a path-scoped target (only
  // certain routes authorized) gets each of its entry points crawled, not just
  // the single `target` URL. Out-of-scope known paths are dropped by the gate.
  for (const p of scope.allow.paths) enqueue(origin + p);
  enqueue(scope.target);

  while (queue.length > 0 && visited.size < CRAWL_LIMIT) {
    const url = queue.shift();
    if (!url || visited.has(url)) continue;
    visited.add(url);

    let res: ProbeResponse;
    try {
      const r = await session.request({ url });
      res = { url, status: r.status, headers: r.headers, body: r.body };
    } catch {
      continue; // gate blocks and transport errors are both "skip this node"
    }

    for (const fp of parseFingerprints(res)) fingerprints.push(fp);
    bus.emit("recon.found", { endpoint: url });

    // Scan every crawled response for exposed PII. This runs in the safe
    // "recon" posture too (no payloads), so a live target's first API response
    // is checked for leaked personal data the moment it is seen. The session's
    // auth state rides along so an unauthenticated exposure can be escalated.
    observePii(url, res.body, res.headers["content-type"] ?? "", session.authenticated === true);

    // Follow links and record forms as attackable endpoints.
    if (/html/i.test(res.headers["content-type"] ?? "") || /<html/i.test(res.body)) {
      const $ = cheerio.load(res.body);
      $("a[href]").each((_, el) => enqueue($(el).attr("href") ?? ""));
      $("script[src]").each((_, el) => enqueue($(el).attr("src") ?? ""));
      $("form").each((_, el) => {
        const action = $(el).attr("action") ?? url;
        const method = ($(el).attr("method") ?? "GET").toUpperCase() === "POST" ? "POST" : "GET";
        let abs: string;
        try {
          abs = new URL(action, url).toString();
        } catch {
          return;
        }
        if (!gate.check(abs).allowed) return;
        endpoints.set(`${method} ${abs}`, { url: abs, method, hasParams: true });
      });
    }

    // SPAs ship their API surface inside JS bundles, not in <a>/<form> markup.
    // Mine those bundles for route literals: concrete paths become probeable
    // endpoints, while parameterized templates are inventoried for the
    // authenticated phase (requesting a raw `{id}` template only makes noise).
    const ctype = res.headers["content-type"] ?? "";
    if (/javascript|ecmascript/i.test(ctype) || /\.m?js(?:$|\?)/i.test(url)) {
      const { concrete, templates } = extractApiPaths(res.body);
      for (const path of concrete) {
        const abs = resolveOnOrigin(path, origin, gate);
        if (abs) {
          endpoints.set(`GET ${abs}`, { url: abs, method: "GET", hasParams: abs.includes("?") });
        }
      }
      for (const path of templates) {
        if (apiTemplates.size >= API_PATH_CAP) break;
        // Gate-check a placeholder-free form; store the readable template.
        if (resolveOnOrigin(path.replace(/\$?\{[^}]+\}/g, "x"), origin, gate)) {
          apiTemplates.add(origin + path);
        }
      }
    }

    const parsed = new URL(url);
    if (parsed.search) {
      endpoints.set(`GET ${url}`, { url, method: "GET", hasParams: true });
    }
  }

  // Real-tool enrichment — best-effort, never on the critical path.
  for (const fp of await techDetect(origin, gate)) fingerprints.push(fp);

  const merged = mergeFingerprints(fingerprints);
  for (const fp of merged) {
    bus.emit("recon.found", {
      endpoint: scope.target,
      component: fp.component,
      version: fp.version,
    });
  }
  return {
    fingerprints: merged,
    endpoints: [...endpoints.values()],
    apiTemplates: [...apiTemplates],
  };
}

/**
 * Shell out to `httpx` for tech detection when it's installed. Gate-checked and
 * fully optional: a missing binary or any error yields no fingerprints, never a
 * crash. Enable nmap service/version detection with NF_RECON_NMAP=1.
 */
async function techDetect(origin: string, gate: ScopeGate): Promise<Fingerprint[]> {
  if (!gate.check(`${origin}/`).allowed) {
    bus.emit("scope.blocked", { url: `${origin}/`, reason: "tool target out of scope" });
    return [];
  }
  const out: Fingerprint[] = [];

  try {
    const { stdout } = await execa("httpx", ["-silent", "-json", "-tech-detect", "-u", origin], {
      timeout: 20_000,
    });
    for (const line of stdout.split("\n")) {
      if (!line.trim()) continue;
      const tech = (JSON.parse(line) as { tech?: string[] }).tech ?? [];
      for (const t of tech) {
        const [name, version] = t.split(":");
        if (name) out.push({ component: name.trim(), version: version?.trim() ?? "unknown" });
      }
    }
  } catch {
    /* httpx absent or failed — fine */
  }

  if (process.env.NF_RECON_NMAP === "1") {
    try {
      const host = new URL(origin).hostname;
      await execa("nmap", ["-sV", "-Pn", "-T4", host], { timeout: 60_000 });
      // Parsing left intentionally light; presence of the scan is the signal.
    } catch {
      /* nmap absent or failed — fine */
    }
  }

  return out;
}

/** Resolve `path` against `origin`, keeping it only if it stays on-origin and the gate allows it. */
function resolveOnOrigin(path: string, origin: string, gate: ScopeGate): string | undefined {
  let abs: string;
  try {
    abs = new URL(path, origin).toString();
  } catch {
    return undefined;
  }
  if (new URL(abs).origin !== origin) return undefined;
  return gate.check(abs).allowed ? abs : undefined;
}

// --- JS bundle route mining -------------------------------------------------
// A single-page app's real attack surface is the set of API routes its bundle
// calls, which never appear as <a>/<form> targets. We recover them from string
// literals in the JS, drop UI routes and static assets, and split parameterized
// templates (`/x/{id}`, `/x/${expr}`) from directly-fetchable concrete paths.

/** Quoted or backtick literal beginning with a single leading slash. */
const PATH_LITERAL_RE = /["'`](\/[A-Za-z0-9_\-./~:%${}]+)["'`]/g;
/** `{id}` (OpenAPI-style) or `${expr}` (JS template) placeholder. */
const PLACEHOLDER_RE = /\$?\{[^}]+\}/;
/** Static-asset extensions we never treat as API routes. */
const ASSET_EXT_RE =
  /\.(?:m?js|cjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|webm|txt|xml|html?|json|wasm)(?:\?|$)/i;
/** Static-asset path prefixes. */
const ASSET_PREFIX_RE = /^\/(?:assets|static|_next|_nuxt|images?|img|fonts?|css|js)\//i;
/** A segment that marks a literal as an API route rather than a UI/doc link. */
const API_SIGNAL_RE =
  /(?:\$?\{[^}]+\}|\/v\d+(?:\/|$)|^\/(?:front|api|internal|graphql|rest|oauth2?|auth|admin|rpc|webhooks?|hooks)(?:\/|$))/i;

/**
 * Mine API route literals from a JS bundle body. Returns `concrete` (directly
 * requestable) and `templates` (contain placeholders — for the authenticated
 * authz phase). Both are de-duplicated and capped.
 */
export function extractApiPaths(body: string): { concrete: string[]; templates: string[] } {
  const concrete = new Set<string>();
  const templates = new Set<string>();
  for (const m of body.matchAll(PATH_LITERAL_RE)) {
    const path = m[1];
    if (!path || path.startsWith("//")) continue; // protocol-relative URL, not a path
    if (path.length < 4 || path.length > 512) continue;
    const templated = PLACEHOLDER_RE.test(path);
    if (!templated && !path.includes("/", 1)) continue; // need >=2 segments unless templated
    if (ASSET_PREFIX_RE.test(path) || ASSET_EXT_RE.test(path)) continue;
    if (!API_SIGNAL_RE.test(path)) continue;
    (templated ? templates : concrete).add(path);
    if (concrete.size + templates.size >= API_PATH_CAP) break;
  }
  return { concrete: [...concrete], templates: [...templates] };
}
