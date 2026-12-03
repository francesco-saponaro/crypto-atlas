import { sensorName, type TlsCell } from "./derive";

// One cell per TLS version: the screen's signature. Its title says, in words, what the cell shows.
export function TlsStrip({ cells }: { cells: TlsCell[] }) {
  return (
    <span className="strip" role="list" aria-label="TLS versions">
      {cells.map((c) => {
        const state = !c.accepted
          ? "not accepted"
          : `${c.weak ? "accepted, deprecated" : "accepted"}; seen by ${c.seenBy.map(sensorName).join(" and ")}${c.partial ? " only" : ""}`;
        return (
          <span
            key={c.version}
            role="listitem"
            className={`cell${c.accepted ? (c.weak ? " weak" : " on") : ""}${c.partial ? " partial" : ""}`}
            title={`${c.version}: ${state}`}
            aria-label={`${c.version}: ${state}`}
          >
            {c.label}
          </span>
        );
      })}
    </span>
  );
}

export function StripLegend() {
  return (
    <div className="legend" aria-label="Key for the TLS columns">
      <span>
        <i className="cell on" aria-hidden="true" /> Accepted
      </span>
      <span>
        <i className="cell weak" aria-hidden="true" /> Accepted, deprecated
      </span>
      <span>
        <i className="cell on partial" aria-hidden="true" /> Seen by one sensor only
      </span>
      <span>
        <i className="cell" aria-hidden="true" /> Not accepted
      </span>
    </div>
  );
}
