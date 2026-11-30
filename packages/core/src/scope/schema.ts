import { z } from "zod";

/** Credentials authenticate an authorized test. They do NOT widen scope. */
const Credentials = z
  .object({
    boundary: z.string(), // logical auth boundary name
    loginUrl: z.string().url(),
    username: z.string(),
    password: z.string(),
  })
  .strict();

export const ScopeFile = z
  .object({
    target: z.string().url(),
    objective: z.string(),
    allow: z.object({
      hosts: z.array(z.string()).min(1),
      paths: z.array(z.string()).default(["/"]), // path prefixes
    }),
    deny: z
      .object({
        paths: z.array(z.string()).default([]),
      })
      .default({ paths: [] }),
    // "recon" = non-exploitation posture: crawl + fingerprint + endpoint
    // inventory only, no attempt primitives ever fire. "full" runs the whole
    // decide/recover loop (lab-only — its attempts send active payloads).
    mode: z.enum(["recon", "full"]).default("full"),
    budgetUsd: z.number().positive().default(5),
    maxSteps: z.number().int().positive().default(40),
    // Max agent-initiated requests/second, enforced by the session throttle.
    // Defaults to the conservative 1/s floor; only raise it with a rate the
    // target's assessment guidelines explicitly permit in writing.
    maxRequestsPerSecond: z.number().positive().default(1),
    credentials: z.array(Credentials).default([]),
  })
  .strict();

export type ScopeFile = z.infer<typeof ScopeFile>;
