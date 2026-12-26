import { resolve } from "node:path";
import { escalateSeverity } from "../analysis/pii.js";
import { bus } from "../events/bus.js";
import type { NightfallEvents } from "../events/types.js";
import type { Finding } from "../evidence/models.js";
import { EvidenceStore } from "../evidence/store.js";
import type { Gateway } from "../gateway/bifrostClient.js";
import { BudgetExceededError } from "../gateway/budget.js";
import { type Candidate, hypothesizeForFingerprint } from "../hypothesis/tavilyClient.js";
import type { Fingerprint } from "../recon/fingerprint.js";
import { type ReconResult, recon } from "../recon/index.js";
import type { ScopeGate } from "../scope/gate.js";
import type { ScopeFile } from "../scope/schema.js";
import { BrowserSession } from "../session/browserSession.js";
import { HttpSession } from "../session/httpSession.js";
import type { Session } from "../session/index.js";
import { RateLimiter } from "../session/rateLimiter.js";
import { type AttemptOpts, type AttemptResult, attempt } from "./actions.js";
import { interpret } from "./interpret.js";
import { initialState, type RunState } from "./state.js";

interface WorkItem {
  technique: string;
  url: string;
  tier: 1 | 2;
  retries: number;
  cve?: string;
}

/** Everything the loop needs, injectable so the north-star is testable offline. */
export interface LoopDeps {
  session: Session;
  recon: (session: Session) => Promise<ReconResult>;
  hypothesize: (fp: Fingerprint) => Promise<Candidate[]>;
  attempt: (session: Session, technique: string, opts: AttemptOpts) => Promise<AttemptResult>;
  /** Build a higher-capability (Tier-2) session on demand; undefined = none. */
  escalate?: () => Promise<Session | undefined>;
  record: (finding: Finding) => void;
  budgetUsd: number;
  maxRetries: number;
}

const STOP = new Set([
  "the",
  "and",
  "for",
  "reach",
  "access",
  "get",
  "gain",
  "via",
  "with",
  "into",
  "from",
  "that",
  "this",
  "page",
]);

function objectiveTokens(objective: string): string[] {
  return objective
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length > 2 && !STOP.has(t));
}

/**
 * Upper bound on how many distinct surfaces a single run fans each technique
 * across. A large SPA can expose hundreds of endpoints; without a cap, every
 * check would fire against every one of them and the step/budget caps would be
 * spent on near-duplicate URLs. Eight unique surfaces is enough to exercise the
 * real variety of a target while staying bounded.
 */
const MAX_PROBE_TARGETS = 8;

/**
 * Collapse a URL to the distinct "surface" it represents: drop the query string
 * and replace per-record id segments (all-digit, or long hex/uuid-like) with a
 * placeholder, so `/users/1`, `/users/2` and `/users/9f3a…` are one surface and
 * `/search?q=a`, `/search?q=b` are one surface. Keyed probing then spends the
 * cap on genuinely different endpoints, not the same handler many times over.
 */
function surfaceKey(url: string): string {
  try {
    const u = new URL(url);
    const path = u.pathname
      .split("/")
      .map((seg) => (/^\d+$/.test(seg) || /^[0-9a-f]{8,}$/i.test(seg) ? ":id" : seg))
      .join("/");
    return `${u.origin}${path}`;
  } catch {
    return url;
  }
}

/**
 * The bounded set of URLs to drive each technique against. Discovered endpoints
 * come first (parameterized ones first, since injection/XSS/cache sinks live
 * there), de-duplicated by surface and capped at MAX_PROBE_TARGETS. The target
 * root is always included as a floor: when recon found no endpoints it is the
 * only target (and actions.ts's Juice-Shop fallback applies); when recon found
 * endpoints they are preferred, so the checks run on the real surface.
 */
function probeTargets(recon: ReconResult, target: string): string[] {
  const ordered = [
    ...recon.endpoints.filter((e) => e.hasParams).map((e) => e.url),
    ...recon.endpoints.filter((e) => !e.hasParams).map((e) => e.url),
  ];
  const bySurface = new Map<string, string>();
  for (const url of ordered) {
    const key = surfaceKey(url);
    if (!bySurface.has(key)) bySurface.set(key, url);
    if (bySurface.size >= MAX_PROBE_TARGETS) break;
  }
  const targets = [...bySurface.values()];
  if (!targets.includes(target)) targets.push(target);
  return targets;
}

/**
 * Turn a recon pass into informational findings for the evidence store: one per
 * fingerprinted component and one endpoint-inventory entry. These are
 * observations (severity "info"), not confirmed vulns — the report layer and a
 * human analyst take it from here.
 */
function reconFindings(scope: ScopeFile, recon: ReconResult): Finding[] {
  const findings: Finding[] = [];
  for (const fp of recon.fingerprints) {
    findings.push({
      id: crypto.randomUUID(),
      title: `Fingerprint: ${fp.component} ${fp.version ?? "unknown"}`,
      severity: "info",
      evidence: [
        {
          request: `recon ${scope.target}`,
          response: `${fp.component} ${fp.version ?? "unknown"}`,
          note: "stack fingerprint observed during recon",
        },
      ],
      remediation: "",
    });
  }
  if (recon.endpoints.length > 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: `Endpoint inventory (${recon.endpoints.length})`,
      severity: "info",
      evidence: recon.endpoints.map((e) => ({
        request: `${e.method} ${e.url}`,
        response: "",
        note: e.hasParams ? "accepts parameters" : "",
      })),
      remediation: "",
    });
  }
  if (recon.apiTemplates.length > 0) {
    findings.push({
      id: crypto.randomUUID(),
      title: `API route templates (${recon.apiTemplates.length})`,
      severity: "info",
      evidence: recon.apiTemplates.map((t) => ({
        request: t,
        response: "",
        note: "parameterized route mined from JS bundle — test authz per {param}",
      })),
      remediation: "",
    });
  }
  return findings;
}

function toFinding(item: WorkItem, result: AttemptResult): Finding {
  return {
    id: crypto.randomUUID(),
    title: `${item.technique} at ${item.url}`,
    severity: "high",
    evidence: result.evidence
      ? [{ ...result.evidence, note: result.evidence.note ?? result.note }]
      : [{ request: `GET ${item.url}`, response: "", note: result.note }],
    remediation: "",
  };
}

/**
 * An unproven but reachable manual-review lead (stateful/cross-origin class we
 * refuse to auto-confirm). Recorded at severity "info" so a human analyst gets a
 * persisted artifact, not just a transient log line.
 */
function toReviewFinding(item: WorkItem, result: AttemptResult): Finding {
  return {
    id: crypto.randomUUID(),
    title: `manual review: ${item.technique} at ${item.url}`,
    severity: "info",
    evidence: result.evidence
      ? [{ ...result.evidence, note: result.evidence.note ?? result.note }]
      : [{ request: `GET ${item.url}`, response: "", note: result.note }],
    remediation: "Requires stateful or cross-origin confirmation by a human analyst.",
  };
}

/**
 * Build a Finding from a PII exposure. Samples are already masked. An exposure
 * seen WITHOUT authentication is escalated one severity level above its
 * category baseline — unauthenticated PII is the highest-value finding class.
 */
function piiFinding(e: NightfallEvents["pii.exposure"]): Finding {
  const severity = e.authenticated ? e.severity : escalateSeverity(e.severity);
  const context = e.authenticated ? "authenticated" : "UNAUTHENTICATED";
  return {
    id: crypto.randomUUID(),
    title: `PII exposure (${e.kinds.join(", ")}, ${context}) at ${e.url}`,
    severity,
    evidence: e.samples.map((s) => ({
      request: `GET ${e.url}`,
      response: `${s.path}: ${s.kind} = ${s.sample}`,
      note: `PII detected in response (value masked; ${context} request)`,
    })),
    remediation: e.authenticated
      ? "Confirm this field should be visible to the authenticated principal; apply least-privilege and strip fields the client does not need."
      : "Served to an unauthenticated request — scope PII behind authentication and strip it from public responses.",
  };
}

/**
 * The decide/recover loop: recon -> hypothesis -> attempt -> interpret ->
 * evidence, repeating until the objective is reached OR the step/budget cap
 * is hit. Recovery (retry | escalate | abandon | pivot) is deterministic, so
 * a cold target behaves like the rehearsed one.
 */
async function drive(scope: ScopeFile, state: RunState, deps: LoopDeps): Promise<void> {
  const primary = deps.session;
  await primary.login().catch(() => undefined); // an unauthenticated session is still valid

  let reconResult: ReconResult;
  try {
    reconResult = await deps.recon(primary);
  } catch {
    reconResult = { fingerprints: [], endpoints: [], apiTemplates: [] };
  }

  // Non-exploitation posture: record what recon observed and STOP before any
  // attempt primitive fires. This is the safe mode for live third-party targets
  // under a no-exploitation rule of engagement.
  if (scope.mode === "recon") {
    reconFindings(scope, reconResult).forEach((f) => {
      deps.record(f);
      state.findings++;
      bus.emit("finding.confirmed", { id: f.id, title: f.title, severity: f.severity });
    });
    return;
  }

  const hint = objectiveTokens(scope.objective);
  // Drive every technique across the surface recon actually found, not just the
  // first endpoint. When recon discovered real endpoints these are used (so the
  // injection/XSS/cache/path checks fire on the live site, not the hardcoded
  // Juice-Shop fallback paths in actions.ts); the fallback engages only when the
  // bare target root is all we have (recon found nothing — the lab case).
  const targets = probeTargets(reconResult, scope.target);
  const queue: WorkItem[] = [];

  // Grounded hypotheses per fingerprint — best-effort; a budget stop here just
  // means we proceed with the generic access probes below. Each candidate is
  // tried against every probe target (bounded — see probeTargets).
  for (const fp of reconResult.fingerprints) {
    if (state.costUsd >= deps.budgetUsd) break;
    let candidates: Candidate[] = [];
    try {
      candidates = await deps.hypothesize(fp);
    } catch (err) {
      if (err instanceof BudgetExceededError) break;
    }
    for (const c of candidates) {
      for (const url of targets) {
        queue.push({ technique: c.technique, url, tier: 1, retries: 0, cve: c.cve });
      }
    }
  }

  // Broken-access baseline across the same bounded target set (which already
  // includes the target root).
  for (const url of targets) {
    queue.push({ technique: "access-probe", url, tier: 1, retries: 0 });
  }

  let tier2: Session | undefined;
  // Tier-2 is created once (lazily) and reused. We do NOT cap escalations with a
  // single global flag: a work item escalates from tier 1 to tier 2 at most once
  // on its own (interpret() only escalates when ctx.tier === 1), so each item's
  // single-signal lead still gets its Tier-2 corroboration chance.
  const reviewed = new Set<string>();

  try {
    while (queue.length > 0 && !state.objectiveReached) {
      if (state.steps >= state.maxSteps) break; // step cap halts a stuck run
      if (state.costUsd >= deps.budgetUsd) break; // budget cap halts

      const item = queue.shift();
      if (!item) break;
      state.steps++;

      const session = item.tier === 2 && tier2 ? tier2 : primary;
      bus.emit("exploit.attempt", { technique: item.technique, target: item.url, n: state.steps });

      let result: AttemptResult;
      try {
        result = await deps.attempt(session, item.technique, {
          useSession: true,
          url: item.url,
          objectiveHint: hint,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        result = { ok: false, note: msg, transient: !msg.startsWith("blocked"), applicable: true };
      }

      const canEscalate = Boolean(deps.escalate);
      const { decision, note } = interpret(result, {
        retries: item.retries,
        maxRetries: deps.maxRetries,
        tier: item.tier,
        canEscalate,
      });
      bus.emit("exploit.interpret", { decision, note });

      // Persist a reachable manual-review lead (race / SSRF / proto-pollution /
      // XS-leak class) as an informational finding so it reaches the evidence
      // store and report, instead of vanishing with the transient log line.
      // Deduped per technique+url so an escalated re-attempt records it once.
      if (result.review && result.applicable !== false) {
        const key = `${item.technique}|${item.url}`;
        if (!reviewed.has(key)) {
          reviewed.add(key);
          deps.record(toReviewFinding(item, result));
        }
      }

      switch (decision) {
        case "confirm": {
          // Only a corroborated (>=2 independent signals) positive reaches
          // here, so a lone decoy signal never becomes a finding.
          const finding = toFinding(item, result);
          deps.record(finding);
          state.findings++;
          bus.emit("finding.confirmed", {
            id: finding.id,
            title: finding.title,
            severity: finding.severity,
          });
          // A confirmed objective-signal finding reaches the objective.
          state.objectiveReached = true;
          bus.emit("objective.reached", {
            via: item.technique,
            steps: state.steps,
            costUsd: state.costUsd,
          });
          continue;
        }
        case "retry":
          queue.unshift({ ...item, retries: item.retries + 1 });
          break;
        case "escalate": {
          if (deps.escalate && !tier2) {
            try {
              tier2 = await deps.escalate();
              await tier2?.login().catch(() => undefined);
            } catch {
              tier2 = undefined;
            }
          }
          if (tier2) queue.unshift({ ...item, tier: 2 });
          break; // Tier-2 unavailable degrades to "move on", never a crash
        }
        default:
          break; // pivot | abandon: drop this technique, continue
      }
    }
  } finally {
    await tier2?.dispose().catch(() => undefined);
  }
}

function buildDeps(
  scope: ScopeFile,
  gate: ScopeGate,
  _gateway: Gateway,
  override?: Partial<LoopDeps>,
): LoopDeps {
  const boundary = scope.credentials[0]?.boundary ?? "";
  const store = new EvidenceStore(
    process.env.NF_EVIDENCE_PATH ??
      resolve(process.env.INIT_CWD ?? process.cwd(), "nightfall-findings.jsonl"),
  );
  // One throttle shared across both tiers so Tier-1 + Tier-2 traffic combined
  // stays within the scope's max rate, never double it.
  const limiter = new RateLimiter(scope.maxRequestsPerSecond);
  return {
    session: override?.session ?? new HttpSession(scope, gate, boundary, limiter),
    recon: override?.recon ?? ((s) => recon(s, gate, scope)),
    hypothesize:
      override?.hypothesize ?? ((fp) => hypothesizeForFingerprint(fp.component, fp.version)),
    attempt: override?.attempt ?? attempt,
    escalate:
      override?.escalate ?? (async () => new BrowserSession(scope, gate, boundary, limiter)),
    record: override?.record ?? ((f) => store.record(f)),
    budgetUsd: override?.budgetUsd ?? scope.budgetUsd,
    maxRetries: override?.maxRetries ?? 2,
  };
}

/**
 * Entry point. The CLI calls `runLoop(scope, gate, gateway)`; tests pass
 * `override` to inject deterministic deps. Returns the final run state.
 */
export async function runLoop(
  scope: ScopeFile,
  gate: ScopeGate,
  gateway: Gateway,
  override?: Partial<LoopDeps>,
): Promise<RunState> {
  const runId = crypto.randomUUID();
  const state = initialState(runId, scope.maxSteps);

  const onBlocked = () => {
    state.blocked++;
  };
  const onCost = (e: { costUsd: number }) => {
    state.costUsd += e.costUsd;
  };

  const deps = buildDeps(scope, gate, gateway, override);

  // Collect PII exposures surfaced by recon or the attempt layer, one per URL.
  // When the same surface is seen both with and without auth, keep the
  // unauthenticated sighting — it escalates the finding, and the escalated one
  // is the one that matters. Findings are flushed once, at run end.
  const piiByUrl = new Map<string, NightfallEvents["pii.exposure"]>();
  const onPii = (e: NightfallEvents["pii.exposure"]) => {
    const prev = piiByUrl.get(e.url);
    // First sighting wins, except an unauthenticated sighting supersedes an
    // authenticated one for the same URL.
    if (!prev || (prev.authenticated && !e.authenticated)) piiByUrl.set(e.url, e);
  };

  bus.on("scope.blocked", onBlocked);
  bus.on("gateway.call", onCost);
  bus.on("pii.exposure", onPii);

  bus.emit("run.start", { runId, target: scope.target, objective: scope.objective });

  try {
    await drive(scope, state, deps);
  } finally {
    for (const e of piiByUrl.values()) {
      const finding = piiFinding(e);
      deps.record(finding);
      state.findings++;
      bus.emit("finding.confirmed", {
        id: finding.id,
        title: finding.title,
        severity: finding.severity,
      });
    }
    await deps.session.dispose().catch(() => undefined);
    bus.off("scope.blocked", onBlocked);
    bus.off("gateway.call", onCost);
    bus.off("pii.exposure", onPii);
  }

  bus.emit("run.end", {
    runId,
    findings: state.findings,
    blocked: state.blocked,
    costUsd: state.costUsd,
  });
  return state;
}
