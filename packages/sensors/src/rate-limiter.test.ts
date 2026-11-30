import { describe, expect, it } from "vitest";
import { RateLimiter, type Clock } from "./rate-limiter.js";

// A fake clock: sleeping just moves its time forward, instantly, and records how long each sleep was
function fakeClock(): Clock & { sleeps: number[] } {
  let time = 1_000;
  const sleeps: number[] = [];
  return {
    sleeps,
    now: () => time,
    sleep: async (ms) => {
      sleeps.push(ms);
      time += ms;
    },
  };
}

describe("RateLimiter", () => {
  it("lets the first connection go straight away", async () => {
    const clock = fakeClock();
    await new RateLimiter(250, clock).wait();
    expect(clock.sleeps).toEqual([]);
  });

  it("makes the next connection wait for the full gap", async () => {
    const clock = fakeClock();
    const limiter = new RateLimiter(250, clock);
    await limiter.wait();
    await limiter.wait();
    await limiter.wait();
    expect(clock.sleeps).toEqual([250, 250]);
  });

  it("gives two callers who arrive together different turns", async () => {
    const clock = fakeClock();
    const limiter = new RateLimiter(250, clock);
    await Promise.all([limiter.wait(), limiter.wait()]); // both ask at the same moment
    expect(clock.sleeps).toEqual([250]); // one goes now, the other waits its turn
  });

  it("refuses a negative or absurd gap", () => {
    expect(() => new RateLimiter(-1)).toThrow();
    expect(() => new RateLimiter(1_000_000)).toThrow();
  });
});
