export interface SessionRequest {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

export interface SessionResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** Common surface for Tier 1 (HTTP) and Tier 2 (browser). */
export interface Session {
  readonly tier: 1 | 2;
  /**
   * Whether this session currently carries authentication (a credentialed
   * login has succeeded). Undefined is treated as unauthenticated. Used to
   * escalate a PII exposure seen without auth above its category baseline.
   */
  readonly authenticated?: boolean;
  login(): Promise<void>;
  /**
   * Probe whether this session currently carries working auth (not bounced to a
   * login form / 401). Used by login() to refuse a false "authenticated" and by
   * the re-auth path. Optional: Tier-2/mock sessions may omit it.
   */
  verify?(): Promise<boolean>;
  request(req: SessionRequest): Promise<SessionResponse>;
  /**
   * Capture a screenshot to `path` and return it, or `undefined` when the
   * session cannot (Tier 1). Used to prove an XSS actually rendered.
   */
  screenshot?(path: string): Promise<string | undefined>;
  dispose(): Promise<void>;
}

export {
  type AuthStrategy,
  authStrategyFor,
  BearerAuth,
  FormAuth,
  type GatedFetch,
  HeaderAuth,
} from "./auth.js";
export { BrowserSession } from "./browserSession.js";
export { HttpSession } from "./httpSession.js";
export { type SessionFactory, SessionManager } from "./manager.js";
