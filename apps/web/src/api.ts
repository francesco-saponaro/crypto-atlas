// Talks to the API. Types come from the API package itself (type-only: nothing of the server is bundled),
// so if the API's response changes shape, this app fails to typecheck instead of failing in the browser.
import type { CorrelatedEndpoint, Finding } from "@crypto-atlas/api";

export type Server = CorrelatedEndpoint & { findings: Finding[] };
export type { Evidence, Finding } from "@crypto-atlas/api";

export async function fetchServers(signal?: AbortSignal): Promise<Server[]> {
  const res = await fetch("/api/endpoints", signal ? { signal } : {});
  if (!res.ok) throw new Error(`The API answered ${res.status}`);
  return ((await res.json()) as { endpoints: Server[] }).endpoints;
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
