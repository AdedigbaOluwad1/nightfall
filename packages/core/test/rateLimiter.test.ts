import { describe, expect, it } from "vitest";
import { type Clock, RateLimiter } from "../src/session/rateLimiter.js";

/** A deterministic clock: sleeping just advances virtual time, no real waiting. */
function fakeClock(): Clock & { sleeps: number[] } {
  let t = 0;
  const sleeps: number[] = [];
  return {
    now: () => t,
    sleep: async (ms: number) => {
      sleeps.push(ms);
      t += ms;
    },
    sleeps,
  };
}

describe("RateLimiter — mechanical max-rate enforcement", () => {
  it("lets the first request through immediately", async () => {
    const clock = fakeClock();
    const rl = new RateLimiter(1, clock);
    await rl.wait();
    expect(clock.sleeps).toEqual([]);
    expect(clock.now()).toBe(0);
  });

  it("spaces sequential requests by the min interval (1/s -> 1000ms)", async () => {
    const clock = fakeClock();
    const rl = new RateLimiter(1, clock);
    await rl.wait();
    await rl.wait();
    await rl.wait();
    expect(clock.sleeps).toEqual([1000, 1000]);
    expect(clock.now()).toBe(2000);
  });

  it("spreads concurrent (un-awaited) callers instead of bursting", async () => {
    const clock = fakeClock();
    const rl = new RateLimiter(1, clock);
    await Promise.all([rl.wait(), rl.wait(), rl.wait()]);
    // 3 grants, 2 gaps of 1000ms: the whole burst is serialized to 1/s.
    expect(clock.sleeps).toEqual([1000, 1000]);
    expect(clock.now()).toBe(2000);
  });

  it("honors a higher permitted rate (10/s -> 100ms)", async () => {
    const clock = fakeClock();
    const rl = new RateLimiter(10, clock);
    await rl.wait();
    await rl.wait();
    expect(clock.sleeps).toEqual([100]);
  });

  it("falls back to the 1/s floor for a non-positive rate", async () => {
    const clock = fakeClock();
    const rl = new RateLimiter(0, clock);
    await rl.wait();
    await rl.wait();
    expect(clock.sleeps).toEqual([1000]);
  });

  it("does not wedge the queue when a prior waiter's work rejects", async () => {
    const clock = fakeClock();
    const rl = new RateLimiter(1, clock);
    // A caller that rejects after acquiring its slot must not block the next.
    await rl
      .wait()
      .then(() => {
        throw new Error("caller work failed");
      })
      .catch(() => undefined);
    await rl.wait();
    expect(clock.now()).toBe(1000);
  });
});
