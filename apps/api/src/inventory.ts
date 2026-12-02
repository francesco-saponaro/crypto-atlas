// Reads what correlation needs from the database. Read-only: nothing here changes any data.
// It always correlates the WHOLE inventory, then filters: "this certificate is also on these other servers"
// needs every server's links. Fine at this size; a cache or a view would come first if it grew large.
import { eq } from "drizzle-orm";
import type { Database } from "./db/client.js";
import { certificates, endpointCertificates, endpointObservations, endpoints, sources } from "./db/schema.js";
import { correlate, type CorrelatedEndpoint } from "./correlate.js";

export async function loadInventory(db: Database): Promise<CorrelatedEndpoint[]> {
  const observations = await db
    .select({
      endpointId: endpointObservations.endpointId,
      host: endpoints.host,
      port: endpoints.port,
      sourceId: endpointObservations.sourceId,
      scannedAt: sources.scannedAt, // when the scan ran: decides which report is the latest
      sensor: endpointObservations.sensor,
      tlsVersions: endpointObservations.tlsVersions,
      cipherSuites: endpointObservations.cipherSuites,
      keyExchangeGroups: endpointObservations.keyExchangeGroups,
      chainTrusted: endpointObservations.chainTrusted,
    })
    .from(endpointObservations)
    .innerJoin(endpoints, eq(endpoints.id, endpointObservations.endpointId))
    .innerJoin(sources, eq(sources.id, endpointObservations.sourceId));

  const links = await db
    .select({
      endpointId: endpointCertificates.endpointId,
      certificateFingerprint: endpointCertificates.certificateFingerprint,
      sourceId: endpointCertificates.sourceId,
    })
    .from(endpointCertificates);

  return correlate(observations, links, await db.select().from(certificates));
}
