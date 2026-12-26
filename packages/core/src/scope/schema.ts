import { z } from "zod";

/**
 * Credentials authenticate an authorized test. They do NOT widen scope.
 * A tagged union by `kind`; `kind` defaults to "form" so existing scope files
 * (which never carried a kind) keep parsing unchanged.
 */
const FormCredential = z
  .object({
    kind: z.literal("form"),
    boundary: z.string(), // logical auth boundary name
    label: z.string().optional(), // identity name for multi-identity tests / report captions
    loginUrl: z.string().url(),
    username: z.string(),
    password: z.string(),
    verifyUrl: z.string().url().optional(), // probe to confirm login (see auth verifier)
    verifyContains: z.string().optional(),
  })
  .strict();

const BearerCredential = z
  .object({
    kind: z.literal("bearer"),
    boundary: z.string(),
    label: z.string().optional(),
    token: z.string().optional(), // static token, OR mint via tokenUrl below
    tokenUrl: z.string().url().optional(), // OAuth2 client-credentials / refresh
    clientId: z.string().optional(),
    clientSecret: z.string().optional(),
    refreshToken: z.string().optional(),
    headerName: z.string().default("authorization"),
    headerPrefix: z.string().default("Bearer "),
  })
  .strict();

const HeaderCredential = z
  .object({
    kind: z.literal("header"), // API key / custom header / raw cookie string
    boundary: z.string(),
    label: z.string().optional(),
    headers: z.record(z.string(), z.string()), // injected verbatim on every request
  })
  .strict();

const Credentials = z.preprocess(
  (v) =>
    v && typeof v === "object" && !Array.isArray(v) && !("kind" in (v as object))
      ? { kind: "form", ...(v as object) }
      : v,
  z.discriminatedUnion("kind", [FormCredential, BearerCredential, HeaderCredential]),
);

export type Credentials = z.infer<typeof Credentials>;
export type FormCredential = z.infer<typeof FormCredential>;
export type BearerCredential = z.infer<typeof BearerCredential>;
export type HeaderCredential = z.infer<typeof HeaderCredential>;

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
