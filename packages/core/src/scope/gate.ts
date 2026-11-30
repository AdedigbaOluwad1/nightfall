import type { ScopeFile } from "./schema.js";

export interface GateDecision {
  allowed: boolean;
  reason: string;
}

/**
 * Segment-aware prefix match. "/audio" matches "/audio" and "/audio/clip" but
 * NOT "/audiobook" — a path prefix is a route boundary, not a raw string
 * prefix, so scope can't leak to a sibling route. "/" matches every path.
 */
function pathMatches(path: string, prefix: string): boolean {
  if (prefix === "/") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path === p || path.startsWith(`${p}/`);
}

/**
 * Deny-by-default request gate. THE most important file in the repo.
 * - No LLM/model call may ever be added here.
 * - A request is allowed only if its host is in allow.hosts AND its path
 *   matches an allow prefix AND matches no deny prefix.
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
      if (pathMatches(path, denied)) {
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
