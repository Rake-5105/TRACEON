import { useRef, useState } from "react";
import { formatStatus as label } from "./api";

type Request = <T>(path: string, body?: unknown, csrf?: string) => Promise<T>;
type Policy = { mode: string; version: number; separate_approver: boolean; risk_required: boolean };
type Preview = { effect: string; blocked: string | null; recommendation: {
  risk: string; action: string; explanation: string; model_version: string | null;
  limitations: string; evidence: Record<string, unknown>; suggest_incident: boolean;
} };
type Snapshot = {
  policy: Policy; role: string; acquisitions: { id: string; acquired_at: string }[];
  requests: { id: string; acquisition: string; action: string; status: string; expires: number; reason: string }[];
  quarantine: { acquisition: string; updated: number }[];
  incidents: { acquisition: string; status: string; severity: string }[];
  indicators: { id: string; kind: string; mode: string; enabled: boolean; value: string }[];
  history: { id: string; action: string; actor: string; at: number; target: string | null;
    detail: { reason?: string; classification?: string } | null }[];
};
const date = (epoch: number) => new Date(epoch * 1000).toLocaleString();

export default function LocalResponse({ id, name, csrf, request }: {
  id: string; name: string; csrf: string; request: Request;
}) {
  const root = "response/" + id;
  const [data, setData] = useState<Snapshot>();
  const [policy, setPolicy] = useState<Policy>();
  const [target, setTarget] = useState("");
  const [action, setAction] = useState("quarantine");
  const [preview, setPreview] = useState<Preview>();
  const [reason, setReason] = useState("");
  const [severity, setSeverity] = useState("medium");
  const [incident, setIncident] = useState("open");
  const [related, setRelated] = useState("");
  const [classification, setClassification] = useState("uncertain");
  const [list, setList] = useState({ kind: "url_host", value: "", mode: "block", days: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<{ binding: string; nonce: string } | null>(null);
  const canWrite = data?.role === "ADMIN" || data?.role === "SECURITY_ANALYST";
  const valid = /^[a-f0-9]{32}$/.test(target);
  const mailbox = name + " (" + id + ")";
  const load = async () => {
    const snapshot = await request<Snapshot>(root);
    setData(snapshot); setPolicy(snapshot.policy);
  };
  const run = async (operation: () => Promise<void>) => {
    setError(""); setBusy(true);
    try { await operation(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : "Response request failed."); }
    finally { setBusy(false); }
  };
  const post = (route: string, body: unknown) => void run(async () => {
    await request(root + route, body, csrf);
    setPreview(undefined); await load();
  });
  const choose = (value: string) => { setTarget(value); setPreview(undefined); };
  const options = (values: string[]) => values.map(value =>
    <option key={value} value={value}>{label(value)}</option>);

  return <details className="monitoring-panel">
    <summary>Local threat response</summary>
    <p>Quarantine and restoration change TRACEON only. Provider mailbox actions are unavailable.</p>
    <button type="button" disabled={busy} onClick={() => void run(load)}>Load or refresh response</button>
    {error && <p role="alert">{error}</p>}
    {data && <>
      <p>{name} · Policy {data.policy.version} · {label(data.policy.mode)} · {label(data.role.toLowerCase())}</p>
      {data.role === "ADMIN" && policy && <fieldset disabled={busy}>
        <legend>Response policy</legend>
        <label>Mode <select value={policy.mode} onChange={event => setPolicy({ ...policy, mode: event.target.value })}>
          {options(["monitoring", "recommendation", "approval", "dry_run"])}
        </select></label>
        <label><input type="checkbox" checked={policy.separate_approver}
          onChange={event => setPolicy({ ...policy, separate_approver: event.target.checked })} /> Require separate approver</label>
        {policy.separate_approver && <p>A mailbox has one local owner. This option blocks approval until a separate authorized approver is available.</p>}
        <label><input type="checkbox" checked={policy.risk_required}
          onChange={event => setPolicy({ ...policy, risk_required: event.target.checked })} /> Require high risk for quarantine</label>
        <button type="button" onClick={() => post("/policy", { mode: policy.mode,
          separate_approver: policy.separate_approver, risk_required: policy.risk_required })}>Save policy version</button>
      </fieldset>}
      <fieldset disabled={busy}>
        <legend>Recommendation and dry run</legend>
        <label>Recent acquisition <select onChange={event => choose(event.target.value)}
          value={data.acquisitions.some(item => item.id === target) ? target : ""}>
          <option value="">Select an acquisition</option>
          {data.acquisitions.map(row => <option key={row.id} value={row.id}>{row.acquired_at} · {row.id.slice(0, 8)}</option>)}
        </select></label>
        <label>Acquisition ID <input maxLength={32} value={target} onChange={event => choose(event.target.value)} /></label>
        <label>Action <select value={action} onChange={event => { setAction(event.target.value); setPreview(undefined); }}>
          {options(["quarantine", "restore"])}
        </select></label>
        <button type="button" disabled={!valid} onClick={() => void run(async () =>
          setPreview(await request<Preview>(root + "/preview/" + target + "?action=" + action)))}>Preview</button>
        {preview && <div>
          <p>Dry run · {preview.effect}</p>
          <p>{label(preview.recommendation.risk)} · {label(preview.recommendation.action)} · {preview.recommendation.explanation}</p>
          {preview.recommendation.suggest_incident && <p>This acquisition merits an incident review.</p>}
          {preview.recommendation.model_version && <p>{preview.recommendation.limitations}</p>}
          <details><summary>Supporting evidence</summary><pre>{JSON.stringify(preview.recommendation.evidence, null, 2)}</pre></details>
          {preview.blocked && <p>{label(preview.blocked)}</p>}
        </div>}
        {canWrite && <label>Action or review reason <input value={reason} maxLength={240}
          onChange={event => setReason(event.target.value)} /></label>}
        {canWrite && <button type="button" disabled={!valid || !reason.trim() || !preview || !!preview.blocked}
          onClick={() => {
            if (!window.confirm("Request local " + action + " for " + mailbox + ", acquisition " + target + "?")) return;
            const binding = JSON.stringify([target, action, reason]);
            if (pending.current?.binding !== binding) {
              pending.current = { binding, nonce: crypto.randomUUID().replaceAll("-", "") };
            }
            const nonce = pending.current.nonce;
            void run(async () => {
              await request(root + "/requests/" + target, { action, reason, nonce }, csrf);
              pending.current = null;
              setPreview(undefined); await load();
            });
          }}>Request approval</button>}
      </fieldset>
      <h4>Response requests</h4>
      <ul>{data.requests.map(row => <li key={row.id}>
        {label(row.action)} · {row.acquisition.slice(0, 8)} · {row.action === "restore" && row.status === "succeeded"
          ? "Restored locally" : label(row.status)} · expires {date(row.expires)} · {row.reason}
        {canWrite && (row.status === "pending" || row.status === "approved") &&
          (row.status === "pending" ? ["approve", "reject", "cancel"] : ["execute", "cancel"]).map(command =>
            <button type="button" key={command} disabled={busy || !reason.trim()} onClick={() => {
              if (window.confirm(label(command) + " local " + row.action + " for " + mailbox + ", acquisition " + row.acquisition + "?"))
                post("/requests/" + row.id + "/" + command, { reason });
            }}>{label(command)}</button>)}
      </li>)}</ul>
      <h4>Local quarantine</h4>
      <ul>{data.quarantine.map(row => <li key={row.acquisition}>{row.acquisition.slice(0, 8)} · {date(row.updated)}
        <button type="button" onClick={() => { choose(row.acquisition); setAction("restore"); }}>Select for restore</button>
      </li>)}</ul>
      <h4>Incidents and feedback</h4>
      <ul>{data.incidents.map(row => <li key={row.acquisition}>{row.acquisition.slice(0, 8)} · {label(row.severity)} · {label(row.status)}
        <button type="button" onClick={() => { choose(row.acquisition); setSeverity(row.severity); setIncident(row.status); }}>Select incident</button>
      </li>)}</ul>
      {canWrite && <fieldset disabled={busy || !valid || !reason.trim()}>
        <legend>Update selected acquisition</legend>
        <label>Severity <select value={severity} onChange={event => setSeverity(event.target.value)}>
          {options(["low", "medium", "high", "critical"])}
        </select></label>
        <label>Status <select value={incident} onChange={event => setIncident(event.target.value)}>
          {options(["open", "investigating", "response_pending", "contained", "resolved", "false_positive"])}
        </select></label>
        <button type="button" onClick={() => post("/incidents/" + target, { severity, status: incident, reason })}>Save incident</button>
        <label>Related acquisition ID <input maxLength={32} value={related}
          onChange={event => setRelated(event.target.value)} /></label>
        <button type="button" disabled={related === target || !/^[a-f0-9]{32}$/.test(related)}
          onClick={() => post("/incidents/" + target + "/related/" + related, { reason })}>Link related message</button>
        <label>Classification <select value={classification} onChange={event => setClassification(event.target.value)}>
          {options(["confirmed_phishing", "confirmed_malicious", "benign", "spam", "false_positive", "uncertain"])}
        </select></label>
        <button type="button" onClick={() => post("/feedback/" + target, { classification, reason })}>Record feedback</button>
      </fieldset>}
      <h4>Mailbox indicator lists</h4>
      <ul>{data.indicators.map(row => <li key={row.id}>{label(row.mode)} · {label(row.kind)} · {row.value} · {row.enabled ? "Enabled" : "Disabled"}
        {canWrite && <button type="button" disabled={busy || !reason.trim()}
          onClick={() => post("/indicators/" + row.id, { enabled: !row.enabled, reason })}>{row.enabled ? "Disable" : "Enable"}</button>}
      </li>)}</ul>
      {canWrite && <fieldset disabled={busy}>
        <legend>Add an exact indicator</legend>
        <label>List <select value={list.mode} onChange={e => setList({ ...list, mode: e.target.value })}>{options(["block", "allow"])}</select></label>
        <label>Type <select value={list.kind} onChange={e => setList({ ...list, kind: e.target.value })}>
          {options(["sender_address", "sender_domain", "url_host", "ip", "sha256"])}
        </select></label>
        <label>Value <input maxLength={254} value={list.value} onChange={e => setList({ ...list, value: e.target.value })} /></label>
        <label>Expires after days <input type="number" min={1} max={365} value={list.days}
          onChange={e => setList({ ...list, days: e.target.value })} /></label>
        <button type="button" disabled={!reason.trim() || !list.value.trim()} onClick={() =>
          post("/indicators", { kind: list.kind, mode: list.mode, value: list.value.trim(), reason,
            expires_days: list.days ? Number(list.days) : null })}>Add indicator</button>
      </fieldset>}
      <h4>Recent response history</h4>
      <ul>{data.history.map(row => <li key={row.id}>{date(row.at)} · {row.actor} · {label(row.action)}
        {row.action === "incident_related_message" && row.target && " · " + row.target}
        {row.detail?.classification && " · " + label(row.detail.classification)}
        {row.detail?.reason && " · " + row.detail.reason}
      </li>)}</ul>
    </>}
  </details>;
}
