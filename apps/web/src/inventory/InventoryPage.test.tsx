// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { InventoryPage } from "./InventoryPage";
import { ecc256, pq } from "./fixtures.test-helper";

afterEach(cleanup);
const now = new Date("2026-12-03T00:00:00Z");
const ready = { state: "ready" as const, servers: [ecc256, pq], at: now };

describe("the inventory page", () => {
  it("leads with the finding: how many servers still accept old TLS, and where the sensors disagree", () => {
    render(<InventoryPage load={ready} onRefresh={() => {}} now={now} />);
    expect(screen.getByRole("heading", { level: 1, name: "Inventory" })).toBeTruthy();
    expect(screen.getByText(/1 of 2 servers still accept TLS 1.0 or 1.1/)).toBeTruthy();
    expect(screen.getByText(/disagree on 1 server\b/)).toBeTruthy();
  });

  it("opens a server's evidence: what each sensor saw, and the findings drawn from it", () => {
    render(<InventoryPage load={ready} onRefresh={() => {}} now={now} />);
    const [host] = screen.getAllByRole("button", { name: "ecc256.badssl.com:443" });
    if (!host) throw new Error("the ecc256 row has no button");
    fireEvent.click(host);
    expect(host.getAttribute("aria-expanded")).toBe("true");
    // The desktop table and the phone list both render (CSS shows one), so the panel appears in each
    expect(screen.getAllByText(/Nmap saw 1.1; TLS probe saw 1.0, 1.1, 1.2/)).toHaveLength(2);
    expect(screen.getAllByText("TLSv1.0 is accepted").length).toBeGreaterThan(0);
  });

  it("lists certificates once each, soonest expiry first, by their common name", () => {
    render(<InventoryPage load={ready} onRefresh={() => {}} now={now} />);
    fireEvent.click(screen.getByRole("tab", { name: /Certificates/ }));
    const rows = screen.getAllByRole("row").slice(1); // skip the header
    expect(rows[0]?.textContent).toContain("*.badssl.com");
    expect(rows[0]?.textContent).toContain("In 25 days");
    expect(rows).toHaveLength(2); // the shared certificate is one row, not two
  });

  it("filters as you type, and says when nothing matches", () => {
    render(<InventoryPage load={ready} onRefresh={() => {}} now={now} />);
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "mlkem" } });
    expect(screen.getByText("1 of 2 servers")).toBeTruthy();
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "nothing-like-this" } });
    expect(screen.getByText(/Nothing matches/)).toBeTruthy();
  });

  it("says plainly when nothing has been imported yet", () => {
    render(<InventoryPage load={{ state: "ready", servers: [], at: now }} onRefresh={() => {}} now={now} />);
    expect(screen.getByText(/No scans imported yet/)).toBeTruthy();
  });

  it("shows a failed load inside the page, with a Retry that asks again", () => {
    const retry = vi.fn();
    render(<InventoryPage load={{ state: "error", message: "The API answered 500", lastGood: null }} onRefresh={retry} now={now} />);
    expect(screen.getByRole("alert").textContent).toContain("Couldn't load the inventory");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledOnce();
  });
});
