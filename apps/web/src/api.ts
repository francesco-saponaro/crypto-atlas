// Talks to the API. Types come from the API package itself (type-only: nothing of the server is bundled),
// so if the API's response changes shape, this app fails to typecheck instead of failing in the browser.
import { useCallback, useEffect, useState } from "react";
import type { ApplicationReadiness, ApplicationRow, CorrelatedEndpoint, Finding } from "@crypto-atlas/api";

export type Server = CorrelatedEndpoint & { findings: Finding[] };
export type Application = ApplicationRow & { readiness: ApplicationReadiness };
export type { Evidence, Finding, LocatedFinding } from "@crypto-atlas/api";

export async function fetchJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, signal ? { signal } : {});
  if (!res.ok) throw new Error(`The API answered ${res.status}`);
  return (await res.json()) as T;
}

export type Loaded<T> = { state: "loading" } | { state: "error"; message: string } | { state: "ready"; data: T };

// Loads one API path for a page, with a reload for the Retry button
export function useApi<T>(path: string): [Loaded<T>, () => void] {
  const [loaded, setLoaded] = useState<Loaded<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setLoaded({ state: "loading" });
    fetchJson<T>(path, controller.signal)
      .then((data) => setLoaded({ state: "ready", data }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setLoaded({ state: "error", message: error instanceof Error ? error.message : "Unknown error" });
      });
    return () => controller.abort();
  }, [path, attempt]);
  return [loaded, useCallback(() => setAttempt((n) => n + 1), [])];
}

export async function fetchServers(signal?: AbortSignal): Promise<Server[]> {
  return (await fetchJson<{ endpoints: Server[] }>("/api/endpoints", signal)).endpoints;
}

export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // the API's own limit, checked here first to save a round trip

export type UploadOutcome =
  | { ok: true; status: "imported" | "already-imported" }
  | { ok: false; message: string };

// Sends a CBOM file exactly as it is. The API does every real check; this only turns its answer into words.
export async function uploadCbom(file: File): Promise<UploadOutcome> {
  if (file.size > MAX_UPLOAD_BYTES) return { ok: false, message: "That file is over 5 MB, the upload limit." };
  const res = await fetch("/api/cboms", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: await file.text(),
  });
  const body = (await res.json().catch(() => ({}))) as { status?: string; error?: string; rule?: string };
  if (res.ok && (body.status === "imported" || body.status === "already-imported")) return { ok: true, status: body.status };
  const reasons: Record<string, string> = {
    "invalid-json": "That file isn't valid JSON.",
    "invalid-cbom": "That file isn't a CycloneDX 1.6 CBOM the inventory can read.",
    "unreadable-cbom": "That CBOM's parts don't fit together.",
    "too-large": "That file is over 5 MB, the upload limit.",
    "rejected-by-database": `The database refused it (${body.rule ?? "a rule"}); nothing was stored.`,
  };
  return { ok: false, message: reasons[body.error ?? ""] ?? `The upload failed (${res.status}).` };
}
