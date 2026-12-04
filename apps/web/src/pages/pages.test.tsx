// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, fireEvent, within } from "@testing-library/react";
import { ServersPage } from "./ServersPage";
import { ServerPage } from "./ServerPage";
import { CertificatesPage } from "./CertificatesPage";
import { CertificatePage } from "./CertificatePage";
import { ProblemsPage } from "./ProblemsPage";
import { ApplicationsPage } from "./ApplicationsPage";
import { ApplicationPage } from "./ApplicationPage";
import { findings, legacyLab, pilot } from "./fixtures.test-helper";
import { ecc256, pq } from "../inventory/fixtures.test-helper";

// The API, answered from the fixtures: pages that fetch their own data get it from here
function mockApi(routes: Record<string, unknown>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (path: string) => {
      const body = routes[path];
      return body === undefined ? new Response("{}", { status: 404 }) : new Response(JSON.stringify(body), { status: 200 });
    }),
  );
}
beforeEach(() => vi.unstubAllGlobals());
afterEach(cleanup);

const now = new Date("2026-12-03T00:00:00Z");
const ready = { state: "ready" as const, servers: [pq, ecc256], at: now };

describe("the servers page", () => {
  it("leads with the answer, and lists the unsafe servers first", () => {
    render(<ServersPage load={ready} onRefresh={() => {}} now={now} />);
    expect(screen.getByText(/1 of 2 servers has a problem to fix now\. Only 1 is protected against future quantum computers\./)).toBeTruthy();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows[0]?.textContent).toContain("ecc256.badssl.com:443"); // unsafe, so above pq
    expect(rows[0]?.textContent).toContain("Unsafe");
    expect(rows[0]?.textContent).toContain("2 to fix now, 1 to plan");
  });

  it("shows which scanners have results for each server, and says when one has none", () => {
    const probeOnly = { ...pq, id: "rsa2048.badssl.com:443", reports: pq.reports.filter((r) => r.sensor === "tls-probe") };
    render(<ServersPage load={{ state: "ready", servers: [ecc256, probeOnly], at: now }} onRefresh={() => {}} now={now} />);
    expect(screen.getByRole("columnheader", { name: "Scanned by" })).toBeTruthy();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows.find((r) => r.textContent?.includes("ecc256"))?.textContent).toContain("TLS probe and Nmap");
    expect(rows.find((r) => r.textContent?.includes("rsa2048"))?.textContent).toContain("TLS probe only");
    expect(screen.getByText(/Nmap has no TLS results for 1 server/)).toBeTruthy();
  });

  it("says plainly when nothing has been scanned yet", () => {
    render(<ServersPage load={{ state: "ready", servers: [], at: now }} onRefresh={() => {}} now={now} />);
    expect(screen.getByText(/No scans yet/)).toBeTruthy();
  });

  it("shows a failed load with a Retry", () => {
    const retry = vi.fn();
    render(<ServersPage load={{ state: "error", message: "The API answered 500", lastGood: null }} onRefresh={retry} now={now} />);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledOnce();
  });
});

describe("one server", () => {
  it("says what's wrong and what to do, then where the scanners disagree", () => {
    render(<ServerPage load={ready} id="ecc256.badssl.com:443" onTitle={() => {}} onRetry={() => {}} now={now} />);
    expect(screen.getByText("This server has problems that can be attacked today.")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "TLS 1.0 is still accepted" })).toBeTruthy();
    expect(screen.getAllByText("What to do").length).toBeGreaterThan(0);
    expect(screen.getByText(/The TLS probe found that this server accepts TLS 1.0 and TLS 1.2\. Nmap didn't report them\./)).toBeTruthy();
    // the rule, in words, so nobody has to guess what the * means
    expect(screen.getByText(/a scanner can miss a version but can't make one up/i)).toBeTruthy();
    // the certificate line says what the numbers are
    expect(screen.getByText(/EC key, 256 bits/)).toBeTruthy();
    expect(screen.getByText(/Expires in \d+ days/)).toBeTruthy();
  });

  it("says when only one scanner has results for a server, and why that can happen", () => {
    const probeOnly = { ...pq, id: "rsa2048.badssl.com:443", reports: pq.reports.filter((r) => r.sensor === "tls-probe") };
    const load = { state: "ready" as const, servers: [ecc256, probeOnly], at: now };
    render(<ServerPage load={load} id="rsa2048.badssl.com:443" onTitle={() => {}} onRetry={() => {}} now={now} />);
    expect(screen.getByText(/Only the TLS probe has results for this server\./)).toBeTruthy();
    expect(screen.getByText(/Nmap scanned on 2026-12-01 but has no TLS results for it/)).toBeTruthy();
  });

  it("says so when a server was never reported", () => {
    render(<ServerPage load={ready} id="nowhere.badssl.com:443" onTitle={() => {}} onRetry={() => {}} now={now} />);
    expect(screen.getByRole("heading", { name: "Server not found" })).toBeTruthy();
  });
});

describe("the certificates page", () => {
  it("lists each certificate once, soonest expiry first, with a status in words", () => {
    render(<CertificatesPage load={ready} onRetry={() => {}} now={now} />);
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]?.textContent).toContain("*.badssl.com");
    expect(rows[0]?.textContent).toContain("Expires soon");
    expect(rows[1]?.textContent).toContain("2 servers"); // the shared YE1 certificate
  });
});

describe("one certificate", () => {
  it("lists every server that uses it", () => {
    const shared = ecc256.certificates[1]?.fingerprint ?? "";
    render(<CertificatePage load={ready} fingerprint={shared} onTitle={() => {}} onRetry={() => {}} now={now} />);
    expect(screen.getByRole("heading", { level: 1, name: "YE1" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "ecc256.badssl.com:443" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "pq.cloudflareresearch.com:443" })).toBeTruthy();
  });
});

describe("the problems page", () => {
  it("groups problems by kind, fix-now first, and says where to start", async () => {
    mockApi({ "/api/findings": { findings } });
    render(<ProblemsPage load={ready} />);
    expect(await screen.findByText(/2 kinds of problem need fixing now\./)).toBeTruthy();
    const cards = screen.getAllByRole("article");
    expect(within(cards[0] as HTMLElement).getByText("Fix now")).toBeTruthy();
    expect(within(cards.at(-1) as HTMLElement).getByText("Plan to fix")).toBeTruthy();
  });
});

describe("the applications", () => {
  it("shows each application's verdict and the reason for its score", async () => {
    mockApi({ "/api/applications": { applications: [legacyLab, pilot] } });
    render(<ApplicationsPage />);
    expect(await screen.findByText(/1 of 2 applications is ready/)).toBeTruthy();
    const [first] = screen.getAllByRole("link");
    expect(first?.textContent).toContain("Not ready");
    expect(first?.textContent).toContain("Its weakest server is tls-v1-0.badssl.com:1010: 2 problems to fix now and 1 to plan.");
    expect(first?.textContent).toContain("100 − (2 × 25) − (1 × 10) = 40 out of 100.");
    // the description is labelled, so it doesn't read like a list of problems
    expect(first?.textContent).toContain("2 servers. What they are: Servers kept on old TLS versions on purpose");
    expect(screen.getByText(/A person chooses which servers belong together/)).toBeTruthy();
    // the score bands use the same colours as the verdicts on the cards
    const how = document.querySelector(".how");
    expect(how?.querySelector(".pill.pos")?.textContent).toBe("Ready");
    expect(how?.querySelector(".pill.warn")?.textContent).toBe("At risk");
    expect(how?.querySelector(".pill.neg")?.textContent).toBe("Not ready");
  });

  it("explains one application's score and lists its servers, weakest first", async () => {
    mockApi({ "/api/applications/app-1": legacyLab });
    const onTitle = vi.fn();
    render(<ApplicationPage id="app-1" onTitle={onTitle} />);
    expect(await screen.findByRole("heading", { level: 1, name: "Legacy TLS lab" })).toBeTruthy();
    await waitFor(() => expect(onTitle).toHaveBeenCalledWith("Legacy TLS lab"));
    expect(screen.getByRole("heading", { name: "Why this score" })).toBeTruthy();
    const rows = screen.getAllByRole("row").slice(1);
    expect(rows[0]?.textContent).toContain("Sets the application's score");
  });
});
