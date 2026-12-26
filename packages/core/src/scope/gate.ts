import type { ScopeFile } from "./schema.js";

export interface GateDecision {
  allowed: boolean;
  reason: string;
}

/**
 * ALLOW-side, segment-aware prefix match. "/audio" matches "/audio" and
 * "/audio/clip" but NOT "/audiobook" — on the allow side a prefix is a route
 * boundary, so scope can't LEAK to a sibling route. "/" matches every path.
 */
function pathMatches(path: string, prefix: string): boolean {
  if (prefix === "/") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path === p || path.startsWith(`${p}/`);
}

/**
 * DENY-side, RAW prefix match — deliberately broader than the allow side. A deny
 * prefix also blocks sibling-prefixed routes: deny "/admin" blocks "/admin",
 * "/admin/x", AND "/admin-backup" / "/administrator". Deny errs toward blocking
 * MORE, the fail-closed direction; using the segment-aware matcher here would
 * WIDEN what the agent may touch past what the operator fenced off. The cost is
 * that a deny can also catch an unintended sibling (deny "/logout" blocks
 * "/logouts") — acceptable in a deny-by-default gate, where over-blocking beats
 * probing a region the operator meant to exclude.
 */
function denyMatches(path: string, prefix: string): boolean {
  if (prefix === "/") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path.startsWith(p);
}

/**
 * Deny-by-default request gate. THE most important file in the repo.
 * - No LLM/model call may ever be added here.
 * - A request is allowed only if its host is in allow.hosts AND its path
 *   matches an allow prefix (segment-aware) AND matches no deny prefix
 *   (raw-prefix, so deny blocks siblings too — fail closed).
 * Out-of-scope access is an automatic challenge failure, so this errs closed.
 */
export class ScopeGate {
  constructor(private readonly scope: ScopeFile) {}

  check(rawUrl: string): GateDecision {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      return { allowed: false, reason: "unparseable URL" };
    }

    const host = url.hostname;
    if (!this.scope.allow.hosts.includes(host)) {
      return { allowed: false, reason: `host ${host} not in allow.hosts` };
    }

    const path = url.pathname;
    for (const denied of this.scope.deny.paths) {
      if (denyMatches(path, denied)) {
        return { allowed: false, reason: `path ${path} matches deny ${denied}` };
      }
    }

    const allowed = this.scope.allow.paths.some((p) => pathMatches(path, p));
    if (!allowed) {
      return { allowed: false, reason: `path ${path} matches no allow prefix` };
    }

    return { allowed: true, reason: "in scope" };
  }
}
