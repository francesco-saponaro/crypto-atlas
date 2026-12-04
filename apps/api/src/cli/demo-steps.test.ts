import { describe, expect, it, vi } from "vitest";
import { demoSteps, waitUntilUp } from "./demo-steps.js";

describe("demoSteps: what pnpm demo starts, in order", () => {
  const steps = demoSteps("/repo", "/usr/bin/node");

  it("loads the scans first, then starts the API, then the web app", () => {
    expect(steps.map((s) => s.name)).toEqual(["seed", "api", "web"]);
  });

  it("seeds before the API starts, because the database file may only be opened by one program at a time", () => {
    const seed = steps.find((s) => s.name === "seed");
    expect(seed?.waitFor).toBe("exit"); // the seed has finished and closed the database before the API opens it
  });

  it("waits for the API and the web app to answer, so the link it prints already works", () => {
    expect(steps.find((s) => s.name === "api")?.waitFor).toBe("http://127.0.0.1:3000/api/endpoints");
    expect(steps.find((s) => s.name === "web")?.waitFor).toBe("http://127.0.0.1:5173/");
  });

  it("runs everything with this same Node (no shell), so stopping the demo stops every part of it", () => {
    for (const s of steps) expect(s.command).toBe("/usr/bin/node");
    expect(steps.find((s) => s.name === "api")?.args).toEqual(["--import", "tsx", "/repo/apps/api/src/server.ts"]);
  });
});

describe("waitUntilUp", () => {
  it("keeps asking until the address answers", async () => {
    const fetchFn = vi.fn().mockRejectedValueOnce(new Error("refused")).mockRejectedValueOnce(new Error("refused")).mockResolvedValue(new Response("ok"));
    await expect(waitUntilUp("http://127.0.0.1:3000/", { timeoutMs: 1000, intervalMs: 1, fetchFn })).resolves.toBe(true);
    expect(fetchFn).toHaveBeenCalledTimes(3);
  });

  it("gives up after the time limit instead of waiting forever", async () => {
    const fetchFn = vi.fn().mockRejectedValue(new Error("refused"));
    await expect(waitUntilUp("http://127.0.0.1:3000/", { timeoutMs: 20, intervalMs: 5, fetchFn })).resolves.toBe(false);
  });
});
