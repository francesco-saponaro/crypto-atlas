import { createServer as createTcpServer, type AddressInfo, type Server, type Socket } from "node:net";
import tls from "node:tls";
import { afterEach, describe, expect, it } from "vitest";
import { probeEndpoint } from "./tls-probe.js";
import { fixture } from "./fixtures.test-helper.js";

// The tests never touch the internet: each one starts a small TLS server on this machine and probes it.
const servers: Server[] = [];
const openSockets: Socket[] = []; // connections a test server is still holding open

// Start a TLS server on a free port, with the test certificate, accepting only the versions given.
async function startTlsServer(options: tls.TlsOptions): Promise<number> {
  const server = tls.createServer({
    key: fixture("rsa-sha256.key"),
    cert: fixture("rsa-sha256.crt"),
    ...options,
  });
  server.on("tlsClientError", () => undefined); // refused handshakes are expected here; don't crash the test
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve)); // port 0: the system picks a free one
  return (server.address() as AddressInfo).port;
}

// Close every server after each test, so tests never affect each other
afterEach(async () => {
  openSockets.splice(0).forEach((socket) => socket.destroy()); // a server can't close while it holds connections
  await Promise.all(servers.splice(0).map((s) => new Promise((resolve) => s.close(resolve))));
});

describe("probeEndpoint", () => {
  it("finds the TLS versions a modern server accepts, and only those", async () => {
    const port = await startTlsServer({ minVersion: "TLSv1.2" });
    const result = await probeEndpoint("localhost", port);
    expect(result.endpoint.tlsVersions).toEqual(["TLSv1.2", "TLSv1.3"]);
  });

  it("notices when a server doesn't offer TLS 1.3", async () => {
    const port = await startTlsServer({ minVersion: "TLSv1.2", maxVersion: "TLSv1.2" });
    const result = await probeEndpoint("localhost", port);
    expect(result.endpoint.tlsVersions).toEqual(["TLSv1.2"]);
  });

  it("records the cipher suites and the key-exchange groups the server picked", async () => {
    const port = await startTlsServer({ minVersion: "TLSv1.2" });
    const result = await probeEndpoint("localhost", port);
    expect(result.endpoint.cipherSuites.length).toBeGreaterThan(0);
    expect(result.endpoint.keyExchangeGroups.length).toBeGreaterThan(0);
  });

  it("returns the certificate, linked to the endpoint by its fingerprint", async () => {
    const port = await startTlsServer({ minVersion: "TLSv1.2" });
    const result = await probeEndpoint("localhost", port);
    expect(result.certificates).toHaveLength(1); // the test certificate is self-signed: a chain of one
    const certificate = result.certificates[0];
    expect(certificate?.keyType).toBe("RSA");
    expect(result.endpoint.certificateFingerprints).toEqual([certificate?.fingerprint]);
  });

  it("inspects a certificate a browser wouldn't trust, and says why", async () => {
    const port = await startTlsServer({ minVersion: "TLSv1.2" });
    const result = await probeEndpoint("localhost", port);
    expect(result.chainTrusted).toBe(false); // self-signed: not trusted
    expect(result.trustError).toBeDefined();
  });

  it("reports the endpoint with our id rules: lowercase host", async () => {
    const port = await startTlsServer({ minVersion: "TLSv1.2" });
    const result = await probeEndpoint("LOCALHOST", port);
    expect(result.endpoint.host).toBe("localhost");
  });

  it("fails clearly when nothing answers on the port", async () => {
    const port = await startTlsServer({}); // find a free port...
    await new Promise((resolve) => servers.splice(0)[0]?.close(resolve)); // ...then close it, so nothing listens there
    await expect(probeEndpoint("localhost", port)).rejects.toThrow("No TLS handshake succeeded");
  });

  it("gives up on a server that never answers, instead of waiting forever", async () => {
    // A plain TCP server that accepts the connection and then says nothing
    const silent = createTcpServer((socket) => openSockets.push(socket));
    servers.push(silent);
    await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", resolve));
    const port = (silent.address() as AddressInfo).port;

    const started = Date.now();
    await expect(probeEndpoint("localhost", port, { timeoutMs: 200 })).rejects.toThrow("No TLS handshake succeeded");
    expect(Date.now() - started).toBeLessThan(3000); // 4 handshakes x 200 ms, with room to spare
  });

  it("refuses a bad port before any network traffic", async () => {
    await expect(probeEndpoint("localhost", 70000)).rejects.toThrow();
  });
});
