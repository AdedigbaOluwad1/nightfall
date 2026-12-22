import { bus } from "../events/bus.js";
import { piiKinds, piiSeverity, scanResponse } from "./pii.js";

/**
 * Scan a response for PII and, when any is found, emit one pii.exposure event
 * for the URL. Best-effort and safe: it never throws into the caller, so a
 * scanning hiccup can never break a crawl or an attempt. This keeps
 * analysis/pii.ts pure (no event bus) while giving recon and the attempt layer
 * a one-line hook that reports every response. Recording is centralized in the
 * loop, which subscribes to pii.exposure (see agent.ts). `authenticated` is the
 * fetching session's auth state, so an exposure seen without auth can be
 * escalated above its category baseline.
 */
export function observePii(
  url: string,
  body: string,
  contentType = "",
  authenticated = false,
): void {
  try {
    const hits = scanResponse(body, contentType);
    if (hits.length === 0) return;
    bus.emit("pii.exposure", {
      url,
      kinds: piiKinds(hits),
      severity: piiSeverity(hits),
      authenticated,
      samples: hits.slice(0, 12).map((h) => ({ path: h.path, kind: h.kind, sample: h.sample })),
    });
  } catch {
    /* never let PII scanning break the crawl or an attempt */
  }
}
