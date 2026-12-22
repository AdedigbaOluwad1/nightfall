import type { Severity } from "../events/types.js";

/**
 * PII field classifier. Runs over a response body (JSON walked structurally, or
 * free text) and flags fields that look like personal data — the capability
 * whose absence let the highest-value Fortify finding (user.meta.email / phone /
 * matric_number, served unauthenticated) sit in the first API response
 * unnoticed. It is intentionally cheap and side-effect-free: it only reads and
 * returns hits; a caller decides whether to emit an event or record a finding.
 *
 * Detection combines two signal types so it is neither blind nor noisy:
 *   - a VALUE signal: the value itself matches a pattern (email, phone, IPv4/6,
 *     a Luhn-valid card number, an SSN, a JWT/long token, a matric number);
 *   - a NAME signal: the field key looks like a PII key (email, ssn, dob, …).
 * A value match is the strong signal and stands on its own; a name-only match is
 * reported at lower confidence and only when the value is a plausible scalar, so
 * a field literally named "name" holding `true` does not raise a flag.
 *
 * Categories live in one table (CATEGORIES) — adding a kind is a one-line edit.
 * Samples are MASKED before they leave this module: the tool must never write a
 * subject's real PII into its own evidence log.
 */

export type PiiKind =
  | "email"
  | "phone"
  | "ip"
  | "matric"
  | "credit-card"
  | "ssn"
  | "national-id"
  | "token"
  | "dob"
  | "address"
  | "name";

/** How a hit was recognized: by its value, its field name, or both. */
export type PiiSignal = "value" | "name" | "value+name";

export interface PiiHit {
  /** JSON path (e.g. `data[0].user.meta.email`) or `body` for free text. */
  path: string;
  kind: PiiKind;
  signal: PiiSignal;
  /** Masked excerpt of the matched value — never the raw PII. */
  sample: string;
  /** The field name, when the hit came from a keyed object property. */
  key?: string;
}

interface Category {
  kind: PiiKind;
  /** Field-name signal. */
  keys: RegExp;
  /** Value-pattern signal (optional — some categories are name-only). */
  value?: RegExp;
  /** Value predicate for checks a regex can't express (e.g. Luhn). */
  valueOk?: (v: string) => boolean;
  /**
   * When set, the value signal counts only alongside a name match. Used for
   * patterns too generic to stand alone (a bare 24+ char token could be any id
   * or hash); the field key has to corroborate it.
   */
  requireKey?: boolean;
  sensitivity: Severity;
}

const EMAIL = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
// Require at least one hex letter so a pure-digit time like 12:34:56 is not
// mistaken for an IPv6 address.
const IPV6 = /^(?=[0-9a-f:]*[a-f])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}$/i;
// Phone value signal requires a '+' country prefix or the NG local form, so it
// does not swallow bare 13–19 digit strings (those are classified as cards).
const PHONE_INTL = /^\+[1-9]\d{6,14}$/;
const PHONE_NG = /^0[7-9]\d{9}$/;
const MATRIC = /^\d{2}\/\d{3,}(?:\/\w+)?$/; // e.g. 25/0407012 or 25/0407/012
const SSN = /^\d{3}-\d{2}-\d{4}$/;
const JWT = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const LONG_TOKEN = /^[A-Za-z0-9_-]{24,}$/; // opaque high-entropy secret/token

/** Luhn check for a candidate card number (digits, spaces/dashes allowed). */
function luhnCard(raw: string): boolean {
  const digits = raw.replace(/[ -]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

const CATEGORIES: Category[] = [
  { kind: "email", keys: /e-?mail/i, value: EMAIL, sensitivity: "medium" },
  { kind: "phone", keys: /phone|mobile|msisdn|\btel\b/i, value: PHONE_INTL, sensitivity: "medium" },
  { kind: "phone", keys: /phone|mobile|msisdn|\btel\b/i, value: PHONE_NG, sensitivity: "medium" },
  { kind: "ip", keys: /\bip\b|ip[_-]?addr|remote[_-]?addr/i, value: IPV4, sensitivity: "medium" },
  { kind: "ip", keys: /\bip\b|ip[_-]?addr|remote[_-]?addr/i, value: IPV6, sensitivity: "medium" },
  { kind: "matric", keys: /matric/i, value: MATRIC, sensitivity: "medium" },
  {
    kind: "credit-card",
    keys: /card|ccnum|\bpan\b|credit/i,
    valueOk: luhnCard,
    sensitivity: "high",
  },
  { kind: "ssn", keys: /ssn|social.?security/i, value: SSN, sensitivity: "high" },
  { kind: "national-id", keys: /\bnin\b|national.?id|passport|\bbvn\b/i, sensitivity: "high" },
  {
    kind: "token",
    keys: /token|secret|api[_-]?key|authorization|access[_-]?token|\bjwt\b/i,
    value: JWT,
    sensitivity: "high",
  },
  {
    kind: "token",
    keys: /token|secret|api[_-]?key|authorization|access[_-]?token/i,
    value: LONG_TOKEN,
    requireKey: true, // a bare long string is only a token when the key says so
    sensitivity: "high",
  },
  // Name-only: an ISO date as a value matches every timestamp, so DOB is keyed.
  { kind: "dob", keys: /\bdob\b|date.?of.?birth|birth.?date/i, sensitivity: "medium" },
  {
    kind: "address",
    keys: /address|street|postal|post.?code|\bzip\b/i,
    sensitivity: "medium",
  },
  {
    kind: "name",
    keys: /first[_-]?name|last[_-]?name|full[_-]?name|sur[_-]?name|given[_-]?name/i,
    sensitivity: "low",
  },
];

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/** Largest body we scan; bounds cost on a huge response. */
const MAX_SCAN_CHARS = 64 * 1024;

/** Mask a value to a recognizable but non-sensitive excerpt. */
function mask(value: string): string {
  const v = value.trim();
  if (v.length <= 4) return "*".repeat(v.length);
  const middle = "*".repeat(Math.min(6, v.length - 3));
  return `${v.slice(0, 2)}${middle}${v.slice(-1)}`;
}

/** A name-only match counts only for a short, non-empty scalar. */
function isPlausibleScalar(str: string): boolean {
  const v = str.trim();
  return v.length > 0 && v.length <= 128;
}

function matchesValue(cat: Category, str: string): boolean {
  if (cat.value?.test(str)) return true;
  if (cat.valueOk?.(str)) return true;
  return false;
}

/** Keep the strongest hit per kind for one field (value+name > value > name). */
function strongestPerKind(hits: PiiHit[]): PiiHit[] {
  const order: Record<PiiSignal, number> = { "value+name": 2, value: 1, name: 0 };
  const best = new Map<PiiKind, PiiHit>();
  for (const h of hits) {
    const prev = best.get(h.kind);
    if (!prev || order[h.signal] > order[prev.signal]) best.set(h.kind, h);
  }
  return [...best.values()];
}

/** Classify a single key/value pair against every category. */
export function classifyField(key: string, value: unknown, path: string): PiiHit[] {
  if (value === null || value === undefined) return [];
  const str = typeof value === "string" ? value : typeof value === "number" ? String(value) : "";
  if (!str) return [];
  const keyLc = key.toLowerCase();
  const hits: PiiHit[] = [];
  for (const cat of CATEGORIES) {
    const nameMatch = cat.keys.test(keyLc);
    // Categories whose value pattern is too generic to stand alone fire only
    // when the field name corroborates them.
    if (cat.requireKey && !nameMatch) continue;
    if (matchesValue(cat, str)) {
      hits.push({
        path,
        kind: cat.kind,
        signal: nameMatch ? "value+name" : "value",
        sample: mask(str),
        key: key || undefined,
      });
    } else if (nameMatch && isPlausibleScalar(str)) {
      hits.push({ path, kind: cat.kind, signal: "name", sample: mask(str), key: key || undefined });
    }
  }
  return strongestPerKind(hits);
}

/** Walk a parsed JSON value, classifying every scalar leaf with its path. */
export function scanJson(value: unknown, path = ""): PiiHit[] {
  const out: PiiHit[] = [];
  if (value === null || value === undefined) return out;
  if (Array.isArray(value)) {
    value.forEach((v, i) => {
      out.push(...scanJson(v, `${path}[${i}]`));
    });
    return out;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const child = path ? `${path}.${k}` : k;
      if (v !== null && typeof v === "object") out.push(...scanJson(v, child));
      else out.push(...classifyField(k, v, child));
    }
    return out;
  }
  // A scalar at the root or a bare array element: value-signal only (no key).
  return classifyField("", value, path || "value");
}

/**
 * Value-signal-only scan of free text / HTML (no field names to lean on). Only
 * categories with a specific standalone value pattern take part — name-only and
 * key-gated (requireKey) categories are skipped, so a long id or hash in a JS
 * bundle is not mistaken for a token.
 */
export function scanText(text: string): PiiHit[] {
  const hits: PiiHit[] = [];
  const seen = new Set<string>();
  const textCats = CATEGORIES.filter((c) => !c.requireKey && (c.value || c.valueOk));
  for (const token of text.split(/[\s"'<>(){}[\],;=&?]+/)) {
    if (!token || token.length < 4 || token.length > 256) continue;
    for (const cat of textCats) {
      if (!matchesValue(cat, token)) continue;
      const dedupeKey = `${cat.kind}:${token}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      hits.push({ path: "body", kind: cat.kind, signal: "value", sample: mask(token) });
    }
  }
  return hits;
}

function tryParseJson(body: string, contentType: string): unknown {
  const looksJson = /json/i.test(contentType) || /^\s*[[{]/.test(body);
  if (!looksJson) return undefined;
  try {
    return JSON.parse(body);
  } catch {
    return undefined;
  }
}

/** De-duplicate hits by (path, kind), keeping the strongest signal. */
function dedupe(hits: PiiHit[]): PiiHit[] {
  const order: Record<PiiSignal, number> = { "value+name": 2, value: 1, name: 0 };
  const best = new Map<string, PiiHit>();
  for (const h of hits) {
    const key = `${h.path}|${h.kind}`;
    const prev = best.get(key);
    if (!prev || order[h.signal] > order[prev.signal]) best.set(key, h);
  }
  return [...best.values()];
}

/**
 * Scan a response body for PII. JSON (by content-type or shape) is walked
 * structurally so hits carry real field paths; anything else is value-scanned
 * as free text. Input is capped at MAX_SCAN_CHARS.
 */
export function scanResponse(body: string, contentType = ""): PiiHit[] {
  if (!body) return [];
  const capped = body.length > MAX_SCAN_CHARS ? body.slice(0, MAX_SCAN_CHARS) : body;
  const parsed = tryParseJson(capped, contentType);
  const hits = parsed !== undefined ? scanJson(parsed) : scanText(capped);
  return dedupe(hits);
}

/** The severity of an exposure = the most sensitive category among its hits. */
export function piiSeverity(hits: PiiHit[]): Severity {
  let rank = 0;
  for (const h of hits) {
    const cat = CATEGORIES.find((c) => c.kind === h.kind);
    if (cat) rank = Math.max(rank, SEVERITY_RANK[cat.sensitivity]);
  }
  const found = (Object.keys(SEVERITY_RANK) as Severity[]).find((s) => SEVERITY_RANK[s] === rank);
  return found ?? "low";
}

/**
 * Escalate a severity one level (capped at critical). Applied to a PII exposure
 * seen WITHOUT authentication: a medium email/phone becomes high, a high card
 * becomes critical. PII seen only behind auth keeps its category baseline.
 */
export function escalateSeverity(severity: Severity): Severity {
  const order: Severity[] = ["info", "low", "medium", "high", "critical"];
  const idx = order.indexOf(severity);
  if (idx === -1) return severity;
  return order[Math.min(idx + 1, order.length - 1)] ?? severity;
}

/** The distinct kinds present in a set of hits, in first-seen order. */
export function piiKinds(hits: PiiHit[]): PiiKind[] {
  const out: PiiKind[] = [];
  for (const h of hits) if (!out.includes(h.kind)) out.push(h.kind);
  return out;
}
