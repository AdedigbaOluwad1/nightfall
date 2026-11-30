/** Injectable clock so the throttle is deterministic under test. */
export interface Clock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

const realClock: Clock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

/**
 * Serialized minimum-interval throttle. Every agent-initiated outbound request
 * awaits `wait()` before it fires, and calls are queued so N concurrent callers
 * are spread at least `minIntervalMs` apart instead of bursting.
 *
 * This is how Nightfall honors an assessment's max-rate / "do not disrupt
 * availability" rule: the cap is mechanical, enforced at the session layer, not
 * a matter of the loop's good intentions. Like the scope gate, it errs on the
 * side of restraint — an unknown or zero rate falls back to 1 request/second.
 */
export class RateLimiter {
  private readonly minIntervalMs: number;
  /** Tail of the serialized queue; each waiter chains off the previous one. */
  private tail: Promise<void> = Promise.resolve();
  /** Earliest timestamp the next grant is allowed to happen. */
  private nextAllowedAt = 0;

  constructor(
    maxRequestsPerSecond: number,
    private readonly clock: Clock = realClock,
  ) {
    const rps = maxRequestsPerSecond > 0 ? maxRequestsPerSecond : 1;
    this.minIntervalMs = Math.ceil(1000 / rps);
  }

  /** Resolve once it is this caller's turn AND the min interval has elapsed. */
  wait(): Promise<void> {
    const run = this.tail.then(async () => {
      const now = this.clock.now();
      const grantAt = Math.max(now, this.nextAllowedAt);
      // Reserve this slot synchronously so queued callers compute off it.
      this.nextAllowedAt = grantAt + this.minIntervalMs;
      const delay = grantAt - now;
      if (delay > 0) await this.clock.sleep(delay);
    });
    // Keep the chain alive even if a waiter rejects, so one failure can't wedge
    // the queue. `wait()` itself still surfaces the error to its own caller.
    this.tail = run.catch(() => undefined);
    return run;
  }
}
