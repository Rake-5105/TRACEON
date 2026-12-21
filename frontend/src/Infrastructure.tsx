import { useEffect, useState } from "react";
import { formatStatus as label } from "./api";
import type { ForensicRequest } from "./ForensicAnalysis";
import world from "./world-outline.json";

export type InfrastructureRef = { id?: string; status: string };
type Source = { status: string; edition?: string; build_at?: string; source?: string };
type Point = {
  status: string; country?: string | null; country_iso?: string | null; region?: string | null;
  city?: string | null; latitude?: number | null; longitude?: number | null; radius_km?: number | null;
};
type Observation = {
  id: string; address: string | null; domain?: string; role: string; trust: string; eligible: boolean;
  field_index?: number; url_index?: number; exclusion?: string | null; observed_at?: string | null;
  location: Point; network: { status: string; asn?: number; organization?: string; network?: string };
};
export type InfrastructureReport = {
  eligible: number; enriched: number; excluded: number; unknown: number; looked_up_at: string;
  provider: Record<string, Source>; observations: Observation[];
  original_lookup_at?: string; original_provider?: Record<string, Source>;
};
type Consent = { enabled: boolean; external: boolean };

export function InfrastructureConsent({ mailbox, csrf, request }: {
  mailbox: string; csrf?: string; request: ForensicRequest;
}) {
  const [enabled, setEnabled] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const path = mailbox + "/infrastructure";
  useEffect(() => {
    let active = true;
    void request<Consent>(path).then(value => {
      if (active) setEnabled(value.enabled);
    }).catch(() => { if (active) setError("Infrastructure settings unavailable."); });
    return () => { active = false; };
  }, [path, request]);
  async function change(value: boolean) {
    setBusy(true);
    setError("");
    try {
      setEnabled((await request<Consent>(path, { enabled: value, test_account: true }, csrf)).enabled);
    } catch {
      setError("Infrastructure settings could not be saved.");
    } finally {
      setBusy(false);
    }
  }
  return <div><label>
    <input type="checkbox" checked={enabled === true} disabled={busy || enabled === undefined}
      onChange={e => void change(e.target.checked)} /> Local infrastructure lookups for future test messages
  </label>{error && <p role="alert">{error}</p>}</div>;
}

const showDate = (value?: string | null) => value ? new Date(value).toLocaleString() : "Unavailable";

function GeographicAreas({ rows }: { rows: Observation[] }) {
  const [selection, setSelection] = useState("");
  const areas = rows.flatMap(row => {
    const { latitude, longitude, radius_km: radius } = row.location;
    if (!row.eligible || latitude == null || longitude == null || radius == null
      || ![latitude, longitude, radius].every(Number.isFinite) || Math.abs(latitude) > 90
      || Math.abs(longitude) > 180 || radius <= 0 || radius > 3000) return [];
    const ry = radius / 111;
    const rx = Math.min(180, ry / Math.max(0.08, Math.cos(latitude * Math.PI / 180)));
    return [{ row, x: longitude + 180, y: 90 - latitude, rx, ry, radius }];
  });
  const current = areas.find(area => area.row.id === selection);
  return <figure className="geo-figure">
    <figcaption>Approximate infrastructure areas · Natural Earth basemap</figcaption>
    <svg className="geo-world" viewBox="0 0 360 180" role="img"
      aria-label="World map of estimated infrastructure areas" data-area-count={areas.length}>
      <path d={world.path} fillRule="evenodd" className="geo-land" />
      {areas.flatMap(({ row, x, y, rx, ry, radius }) => [-360, 0, 360].map(offset =>
        <ellipse key={row.id + ":" + offset} cx={x + offset} cy={y} rx={rx} ry={ry}
          className={"geo-area " + (row.role === "link_host" ? "geo-link" : "geo-relay")
            + (row.id === selection ? " geo-selected" : "")}>
          <title>{row.address} · {label(row.role)} · approximate {radius} km radius</title>
        </ellipse>))}
    </svg>
    {areas.length > 0 ? <>
      <label>Highlight an estimate <select value={selection} onChange={e => setSelection(e.target.value)}>
        <option value="">All areas</option>
        {areas.map(({ row }) => <option key={row.id} value={row.id}>
          {row.address} · {label(row.role)} · {row.id}
        </option>)}
      </select></label>
      <p>Teal shows link hosts. Amber shows relay infrastructure. Areas are approximate on this projection.
        {current && " Selected radius " + current.radius + " km."}</p>
    </> : <p>No eligible estimate with a displayable radius.</p>}
  </figure>;
}

export function InfrastructureEvidence({ data, fixture = false }: {
  data: InfrastructureReport; fixture?: boolean;
}) {
  const [filter, setFilter] = useState("all");
  const rows = data.observations.filter(row => filter === "all"
    || (filter === "eligible" ? row.eligible : !row.eligible));
  return <section className="monitoring-panel geo-panel" aria-label="Infrastructure and Geolocation">
    <h4>Infrastructure &amp; Geolocation</h4>
    {fixture && <p role="status"><strong>Fixture demo · synthetic database values</strong></p>}
    <p>Estimates describe IP infrastructure and can be outdated or inaccurate.
      They cannot identify a person or their location.</p>
    <dl className="monitoring-counts">
      <div><dt>Eligible</dt><dd>{data.eligible}</dd></div>
      <div><dt>Enriched</dt><dd>{data.enriched}</dd></div>
      <div><dt>Excluded</dt><dd>{data.excluded}</dd></div>
      <div><dt>Unknown</dt><dd>{data.unknown}</dd></div>
    </dl>
    <p>Local lookup only · External requests off · Viewed {showDate(data.looked_up_at)}</p>
    {data.original_lookup_at && <p>Original evaluation {showDate(data.original_lookup_at)}</p>}
    <ul>{Object.entries(data.provider).map(([kind, source]) => <li key={kind}>
      {kind === "location" ? "City or Country" : "ASN"} · {label(source.status)}
      {source.edition && " · " + source.edition}{source.build_at && " · " + showDate(source.build_at)}
    </li>)}</ul>
    <label>Evidence filter <select value={filter} onChange={e => setFilter(e.target.value)}>
      <option value="all">All observations</option><option value="eligible">Eligible</option>
      <option value="excluded">Excluded</option>
    </select></label>
    <GeographicAreas rows={rows} />
    {!rows.length ? <p>No observations for this selection.</p> :
      <div className="geo-table"><table><caption>Scoped IP and host observations</caption>
        <thead><tr><th scope="col">Observation</th><th scope="col">Role and trust</th>
          <th scope="col">Location estimate</th><th scope="col">Network context</th></tr></thead>
        <tbody>{rows.map(row => <tr key={row.id}>
          <td>{row.address ?? row.domain ?? "Unknown"}<br />{row.id}
            {row.observed_at && <><br />Observed {showDate(row.observed_at)}</>}</td>
          <td>{label(row.role)}<br />{label(row.trust)}
            {row.exclusion && <><br />{label(row.exclusion)}</>}</td>
          <td>{[row.location.city, row.location.region, row.location.country ?? row.location.country_iso]
            .filter(Boolean).join(", ") || label(row.location.status)}
            {row.location.radius_km != null && <><br />Approx. {row.location.radius_km} km radius</>}</td>
          <td>{row.network.asn ? "AS" + row.network.asn : label(row.network.status)}
            {row.network.organization && <><br />{row.network.organization}</>}
            {row.network.network && <><br />{row.network.network}</>}</td>
        </tr>)}</tbody>
      </table></div>}
  </section>;
}

export default function Infrastructure({ mailbox, result, request }: {
  mailbox: string; result: InfrastructureRef; request: ForensicRequest;
}) {
  const [data, setData] = useState<InfrastructureReport>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function load() {
    if (!result.id) return;
    setBusy(true);
    setError("");
    try {
      setData(await request<InfrastructureReport>(mailbox + "/infrastructure/" + result.id));
    } catch {
      setError("Infrastructure observations could not be loaded.");
    } finally {
      setBusy(false);
    }
  }
  if (!result.id) return <p>Infrastructure lookups unavailable.</p>;
  return <div><button type="button" aria-expanded={!!data} disabled={busy}
    onClick={() => data ? setData(undefined) : void load()}>
    {data ? "Hide infrastructure evidence" : "Infrastructure & Geolocation"}
  </button>{error && <p role="alert">{error}</p>}{data && <InfrastructureEvidence data={data}
    fixture={Object.values(data.provider).some(source => source.source === "MaxMind test MMDB")} />}</div>;
}
