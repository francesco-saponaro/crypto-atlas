// The rate limit: a minimum gap between any two connections the probe opens.
// Many handshakes in a burst can look like an attack to whoever runs the server, and some will block you.

// The clock is passed in, so tests can use a fake one: they prove the gap is respected without really waiting.
export interface Clock {
  now(): number; // the current time in milliseconds
  sleep(ms: number): Promise<void>; // wait this long
}

export const realClock: Clock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

export class RateLimiter {
  private nextSlot = 0; // the earliest time the next connection may start

  constructor(
    private readonly minGapMs: number,
    private readonly clock: Clock = realClock,
  ) {
    // Guardrail on the guardrail: a negative or absurd gap is a mistake, not a setting
    if (!Number.isInteger(minGapMs) || minGapMs < 0 || minGapMs > 60_000) {
      throw new Error("The rate limit gap must be a whole number of milliseconds between 0 and 60000");
    }
  }

  // Wait until it's our turn to connect.
  async wait(): Promise<void> {
    const now = this.clock.now();
    const slot = Math.max(now, this.nextSlot); // our turn: now, or later if someone connected recently
    this.nextSlot = slot + this.minGapMs; // book the slot BEFORE waiting, so two callers can't take the same one
    if (slot > now) await this.clock.sleep(slot - now);
  }
}
