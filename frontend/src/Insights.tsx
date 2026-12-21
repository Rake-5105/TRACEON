import { useEffect, useRef, useState } from "react";
import { formatStatus } from "./api";

type Request = <T>(path: string, body?: unknown, csrf?: string) => Promise<T>;
type Page<T> = { items: T[]; next_after: string | null };
type Campaign = { id: string; severity: string; status: string; first_at: number; last_at: number };
type Anomaly = { id: string; email: string; category: string; status: string; strength: string;
  score?: number; observed: unknown; expected: unknown; detected: number; explanation: string };
type Profile = { campaigns: boolean; behavior: boolean; window_days?: number; rules?: boolean;
  similarity?: number; status: string; baseline?: { samples: number; days: number;
    model: string; model_samples: number; observation_state: string;
    frequent_domains: [string, number][]; periods: Record<string, number>;
    attachment_samples: number; attachment_types: [string, number][] } | null };
type Detail = { campaign: Campaign; timeline: {id: string; acquired_at: string;
  ml: {state: string} | null}[]; graph: {
    nodes: {id: string; kind: string}[];
    links: {source: string; target: string; reasons: string[]; strength: string;
      body_similarity: number; matches: {kind: string; findings: number[]}[]}[];
  }; reviews: {at: number; status: string | null; note: string | null}[] };

const campaignStates = ["candidate", "under_review", "confirmed", "dismissed", "closed"];
const anomalyStates = ["new", "under_review", "confirmed", "false_positive", "resolved"];
const date = (stamp: number) => new Date(stamp * 1000).toLocaleString();

function CampaignGraph({ graph }: {graph: Detail["graph"]}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const ctx = canvas.current?.getContext("2d");
    if (!ctx) return;
    ctx.clearRect(0, 0, 620, 320);
    const visible = graph.nodes.filter(node => node.kind === "email").slice(0, 20);
    const points = new Map(visible.map((node, index) => {
      const angle = 2 * Math.PI * index / Math.max(visible.length, 1);
      return [node.id, { x: 310 + 230 * Math.cos(angle), y: 160 + 115 * Math.sin(angle) }];
    }));
    for (const edge of graph.links) {
      const from = points.get(edge.source);
      const to = points.get(edge.target);
      if (!from || !to) continue;
      ctx.strokeStyle = edge.strength === "strong" ? "#067a79" : "#697d98";
      ctx.lineWidth = edge.strength === "strong" ? 3 : 1.5;
      ctx.beginPath();
      ctx.moveTo(from.x, from.y);
      ctx.lineTo(to.x, to.y);
      ctx.stroke();
    }
    ctx.font = "12px monospace";
    ctx.textAlign = "center";
    for (const [id, point] of points) {
      ctx.beginPath();
      ctx.fillStyle = "#07588a";
      ctx.arc(point.x, point.y, 7, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#132638";
      ctx.fillText(id.slice(0, 8), point.x, point.y + 21);
    }
  }, [graph]);
  return <canvas ref={canvas} width={620} height={320} className="campaign-graph"
    role="img" aria-label="Campaign links among the first 20 acquisitions. The evidence list provides the link details." />;
}

export default function Insights({ id, csrf, request }: {id: string; csrf?: string; request: Request}) {
  const [profile, setProfile] = useState<Profile>();
  const [campaigns, setCampaigns] = useState<Page<Campaign>>();
  const [anomalies, setAnomalies] = useState<Page<Anomaly>>();
  const [state, setState] = useState("");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState<{kind: string; value: string} | null>(null);
  const [detail, setDetail] = useState<Detail>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const root = "insights/" + id;

  async function run(task: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await task();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load mailbox intelligence.");
    } finally {
      setBusy(false);
    }
  }
  async function list(after = "", query = search) {
    const path = new URLSearchParams({ after });
    if (state) path.set("status", state);
    if (severity) path.set("severity", severity);
    const page = query
      ? await request<Page<Campaign>>(root + "/campaign-search", { ...query, after }, csrf)
      : await request<Page<Campaign>>(root + "/campaigns?" + path);
    setCampaigns(page);
  }
  async function load() {
    const data = await request<Profile>(root + "/profile");
    setProfile(data);
    if (data.campaigns) await list();
    else { setCampaigns(undefined); setDetail(undefined); }
    if (data.behavior) setAnomalies(await request<Page<Anomaly>>(root + "/anomalies"));
    else setAnomalies(undefined);
  }
  async function inspect(campaign: string) {
    setDetail(await request<Detail>(root + "/campaigns/" + campaign));
  }
  const baseline = profile?.baseline;

  return <section className="monitoring-panel" aria-label="Mailbox intelligence">
    <h4>Mailbox intelligence</h4>
    <button type="button" disabled={busy} onClick={() => void run(load)}>
      {profile ? "Refresh results" : "Open intelligence"}
    </button>
    {busy && <p role="status">Loading mailbox intelligence…</p>}
    {error && <p role="alert">{error}</p>}
    {profile && <>
      <p role="status">Analysis {formatStatus(profile.status)}</p>
      <form className="mailbox-actions" key={JSON.stringify([
        profile.campaigns, profile.behavior, profile.window_days, profile.similarity, profile.rules,
      ])} onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        if (!window.confirm("Apply these local analysis settings to this dedicated test mailbox?")) return;
        void run(async () => {
          await request(root + "/consent", {
            test_account: true, campaigns: form.has("campaigns"), behavior: form.has("behavior"),
            window_days: Number(form.get("window")), similarity: Number(form.get("similarity")),
            rules: form.has("rules"),
          }, csrf);
          setDetail(undefined);
          await load();
        });
      }}>
        <label><input name="campaigns" type="checkbox" defaultChecked={profile.campaigns} /> Campaign leads</label>
        <label><input name="behavior" type="checkbox" defaultChecked={profile.behavior} /> Behavioral profiling</label>
        <label><input name="rules" type="checkbox" defaultChecked={profile.rules ?? true} /> Behavioral rules</label>
        <label>History days <input name="window" type="number" min={7} max={90} defaultValue={profile.window_days ?? 30} required /></label>
        <label>Template similarity <input name="similarity" type="number" min={0.55} max={0.95} step={0.01}
          defaultValue={profile.similarity ?? 0.65} required /></label>
        <button disabled={!csrf || busy}>Save test mailbox consent</button>
      </form>
      {(profile.campaigns || profile.behavior) && <button type="button" disabled={!csrf || busy}
        onClick={() => void run(async () => {
          await request(root + "/rebuild", {}, csrf);
          await load();
        })}>Queue rebuild</button>}
    </>}
    {campaigns && <>
      <h5>Campaign leads</h5>
      <form className="mailbox-actions" onSubmit={event => {
        event.preventDefault();
        setSearch(null);
        void run(() => list("", null));
      }}>
        <label>Status <select value={state} onChange={event => setState(event.target.value)}>
          <option value="">All</option>
          {campaignStates.map(value => <option key={value} value={value}>{formatStatus(value)}</option>)}
        </select></label>
        <label>Severity <select value={severity} onChange={event => setSeverity(event.target.value)}>
          <option value="">All</option>
          {["low", "medium", "high"].map(value => <option key={value}>{value}</option>)}
        </select></label>
        <button disabled={busy}>Filter active leads</button>
      </form>
      <form className="mailbox-actions" onSubmit={event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const query = {kind: String(form.get("kind")), value: String(form.get("value"))};
        setSearch(query);
        void run(() => list("", query));
      }}>
        <label>Indicator type <select name="kind">{["url", "domain", "ip", "sha256"].map(kind =>
          <option key={kind}>{kind}</option>)}</select></label>
        <label>Exact indicator <input name="value" required maxLength={2048} /></label>
        <button disabled={!csrf || busy}>Search current and historical leads</button>
      </form>
      {campaigns.items.length === 0 ? <p>No matching campaign leads.</p> : <ul>
        {campaigns.items.map(item => <li key={item.id}>
          <button type="button" disabled={busy} onClick={() => void run(() => inspect(item.id))}>
            Lead {item.id.slice(0, 8)}
          </button>{" "}{item.severity} · {formatStatus(item.status)} · {date(item.first_at)} – {date(item.last_at)}
        </li>)}
      </ul>}
      {campaigns.next_after && <button type="button" disabled={busy}
        onClick={() => void run(() => list(campaigns.next_after!))}>Next leads</button>}
    </>}
    {detail && <>
      <h5>Lead {detail.campaign.id.slice(0, 8)} · {detail.timeline.length} associated acquisitions</h5>
      <h6>Evidence graph</h6>
      <p>{detail.graph.nodes.length} displayed nodes. Each edge connects two source acquisitions.</p>
      <CampaignGraph graph={detail.graph} />
      <ul>{detail.graph.links.map(link => <li key={link.source + link.target}>
        <code>{link.source.slice(0, 8)} ↔ {link.target.slice(0, 8)}</code>{" "}
        {link.strength} · {link.reasons.map(formatStatus).join(", ")}
        {" · "}Template similarity {link.body_similarity}
        {link.matches.length > 0 && <ul>{link.matches.map((match, index) => <li key={index}>
          {match.kind.toUpperCase()}{match.findings.length > 0 && " · intelligence finding " + match.findings.join(", ")}
        </li>)}</ul>}
      </li>)}</ul>
      <h6>Timeline</h6>
      <ol>{detail.timeline.map(item => <li key={item.id}>{new Date(item.acquired_at).toLocaleString()}
        {" · "}<code>{item.id.slice(0, 8)}</code>{item.ml && " · " + formatStatus(item.ml.state)}</li>)}</ol>
      <label>Review status <select value={detail.campaign.status} disabled={!csrf || busy}
        onChange={event => {
          const status = event.target.value;
          void run(async () => {
            await request(root + "/campaigns/" + detail.campaign.id + "/review", { status }, csrf);
            await inspect(detail.campaign.id);
            await list();
          });
        }}>{campaignStates.map(value => <option key={value} value={value}>{formatStatus(value)}</option>)}</select></label>
      <form className="mailbox-actions" onSubmit={event => {
        event.preventDefault();
        const form = event.currentTarget;
        const text = new FormData(form).get("note");
        void run(async () => {
          await request(root + "/campaigns/" + detail.campaign.id + "/notes", { text }, csrf);
          form.reset();
          await inspect(detail.campaign.id);
        });
      }}>
        <label>Investigation note <input name="note" maxLength={500} required /></label>
        <button disabled={!csrf || busy}>Add note</button>
      </form>
      {!!detail.reviews.length && <ul>{detail.reviews.map((entry, index) =>
        <li key={index}>{date(entry.at)} · {entry.note || formatStatus(entry.status ?? "review")}</li>)}</ul>}
    </>}
    {profile?.behavior && <>
      <h5>Behavioral baseline</h5>
      {baseline ? <>
        <p>{baseline.samples} observed acquisitions across {baseline.days} UTC days · {formatStatus(baseline.observation_state)}</p>
        <p>Isolation Forest {formatStatus(baseline.model)} · {baseline.model_samples} training observations</p>
        <p>Attachment coverage {baseline.attachment_samples} monitored acquisitions</p>
        {baseline.frequent_domains.length > 0 && <ul aria-label="Frequent sender domains">
          {baseline.frequent_domains.map(([domain, count]) => <li key={domain}>{domain} · {count}</li>)}
        </ul>}
        <details><summary>Communication periods and attachment types</summary>
          <ul>{Object.entries(baseline.periods).sort().map(([slot, count]) => <li key={slot}>{slot} (UTC) · {count}</li>)}</ul>
          <ul>{baseline.attachment_types.map(([type, count]) => <li key={type}>{type} · {count}</li>)}</ul>
        </details>
      </> : <p>Waiting for the mailbox baseline.</p>}
      {anomalies && (anomalies.items.length === 0 ? <p>No behavioral anomalies recorded.</p> : <ul>
        {anomalies.items.map(entry => <li key={entry.id}>
          {formatStatus(entry.category)} · {entry.strength} · {date(entry.detected)}
          {" · "}Acquisition <code>{entry.email.slice(0, 8)}</code>
          <p>{entry.explanation}</p>
          <p>Observed {JSON.stringify(entry.observed)} · Baseline {JSON.stringify(entry.expected)}
            {entry.score !== undefined && " · Model score " + entry.score}</p>
          <label>Review {formatStatus(entry.category)} <select value={entry.status} disabled={!csrf || busy}
            onChange={event => {
              const status = event.target.value;
              void run(async () => {
                await request(root + "/anomalies/" + entry.id + "/review", { status }, csrf);
                setAnomalies(await request<Page<Anomaly>>(root + "/anomalies"));
              });
            }}>{anomalyStates.map(value => <option key={value} value={value}>{formatStatus(value)}</option>)}</select></label>
        </li>)}
      </ul>)}
      {anomalies?.next_after && <button type="button" disabled={busy} onClick={() => void run(async () => {
        setAnomalies(await request<Page<Anomaly>>(root + "/anomalies?after=" + anomalies.next_after));
      })}>Next anomalies</button>}
    </>}
  </section>;
}
