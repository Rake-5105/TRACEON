import { useState } from "react";
import { formatStatus as label } from "./api";

type MailboxRequest = <T>(path: string, body?: unknown, csrf?: string) => Promise<T>;
type Item = { id: string; kind: string; size: number; digest: string; stored: number;
  acquisition: string | null; integrity: string; restricted: boolean; retain_until: number };
type Collection = { id: string; title: string; status: string };
type Detail = { id: string; status: string; total: number; totals: Record<string, number>; items: Item[];
  custody_verified: boolean; next_offset: number | null };
type Entry = { entry: { id: string; stamp: number; actor: string; kind: string; reason: string;
  evidence?: string; details: Record<string, unknown> }; hash: string };
type Timeline = { id: string; kind: string; description: string; source: string; module: string;
  time: string | null; original: string | number | null; evidence: string | null };
type Page<T> = { items: T[]; next_offset: number | null };
type ItemDetail = { metadata: { id: string; acquired: string; representation: string; parent?: string };
  restricted: boolean; retain_until: number; history: Entry[]; custody_verified: boolean };
const stamp = (value: number) => new Date(value * 1000).toLocaleString();

export default function EvidenceVault({ id, csrf, request }: {
  id: string; csrf?: string; request: MailboxRequest;
}) {
  const root = "evidence/" + id;
  const [cases, setCases] = useState<Collection[]>();
  const [active, setActive] = useState("");
  const [selected, setSelected] = useState<Detail>();
  const [custody, setCustody] = useState<Page<Entry> & {verified: boolean}>();
  const [timeline, setTimeline] = useState<Page<Timeline>>();
  const [item, setItem] = useState<ItemDetail>();
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("");
  const [descending, setDescending] = useState(false);
  const [timelineEvidence, setTimelineEvidence] = useState("");
  const [timelineStart, setTimelineStart] = useState("");
  const [timelineEnd, setTimelineEnd] = useState("");

  async function run(task: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try { await task(); }
    catch (cause) {
      setError(cause instanceof Error ? cause.message : "Evidence request failed.");
    } finally { setBusy(false); }
  }
  async function list() {
    const first = await request<{items: Collection[]; active_collection?: string;
      next_after: string | null}>(root);
    const rest = first.next_after
      ? await request<{items: Collection[]}>(root + "?after=" + first.next_after) : {items: []};
    setCases([...first.items, ...rest.items]);
    setActive(first.active_collection ?? "");
  }
  async function open(cid: string, offset = 0) {
    setSelected(await request<Detail>(root + "/" + cid + "?offset=" + offset, undefined, csrf));
    if (!offset) {
      setCustody(undefined); setTimeline(undefined); setItem(undefined);
    }
  }
  async function readTimeline(offset = 0) {
    if (!selected) return;
    const params = new URLSearchParams({ descending: String(descending), offset: String(offset) });
    if (filter) params.set("kind", filter.toUpperCase());
    if (timelineEvidence) params.set("evidence", timelineEvidence);
    if (timelineStart) params.set("start", String(new Date(timelineStart).getTime() / 1000));
    if (timelineEnd) params.set("end", String(new Date(timelineEnd).getTime() / 1000));
    setTimeline(await request<Page<Timeline>>(root + "/" + selected.id + "/timeline?" + params, undefined, csrf));
  }
  async function readCustody(offset = 0) {
    if (selected) setCustody(await request<Page<Entry> & {verified: boolean}>(
      root + "/" + selected.id + "/custody?offset=" + offset, undefined, csrf));
  }
  async function save(path: string, filename: string) {
    const response = await fetch("/api/v1/mailboxes/" + path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Mailbox-CSRF": csrf ?? "" },
      body: JSON.stringify({ reason }),
    });
    if (!response.ok) throw new Error("The vault declined the requested download.");
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement("a");
    anchor.href = url; anchor.download = filename; anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    const digest = response.headers.get("X-Content-SHA256");
    if (digest) setNotice("Export SHA-256 " + digest);
  }
  const path = selected ? root + "/" + selected.id : root;
  const needsReason = !csrf || busy || !reason.trim();

  return <section className="monitoring-panel" aria-label="Evidence vault">
    <h4>Evidence vault</h4>
    <button type="button" disabled={busy} onClick={() => void run(list)}>Open collections</button>
    {busy && <p role="status">Working in the evidence vault…</p>}
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {cases && <>
      <form className="mailbox-actions" onSubmit={event => {
        event.preventDefault();
        const form = event.currentTarget;
        const title = new FormData(form).get("title");
        void run(async () => {
          const response = await request<{id: string}>(root, { reason: title, test_account: true }, csrf);
          form.reset();
          await list();
          await open(response.id);
        });
      }}>
        <label>Collection name <input name="title" required maxLength={240} /></label>
        <label><input type="checkbox" required /> Dedicated test evidence</label>
        <button disabled={!csrf || busy}>Create collection</button>
      </form>
      {cases.length === 0 ? <p>No evidence collections.</p> : <ul>{cases.map(entry => <li key={entry.id}>
        <button type="button" disabled={busy} onClick={() => void run(() => open(entry.id))}>
          {entry.title}
        </button>{" "}{label(entry.status)} {active === entry.id && "· monitoring preserves evidence"}
      </li>)}</ul>}
    </>}
    {selected && <>
      <h5>Collection <code>{selected.id}</code></h5>
      <p>{selected.total} evidence objects · {label(selected.status)} · custody {selected.custody_verified ? "verified" : "unverified"}</p>
      <p>{Object.entries(selected.totals).map(([name, count]) => label(name) + " " + count).join(" · ")}</p>
      <div className="mailbox-actions">
        <button type="button" disabled={!csrf || busy || selected.status === "closed"}
          onClick={() => void run(async () => {
            if (active !== selected.id && !window.confirm("Preserve future monitored test messages in this collection?")) return;
            await request(root + "/monitor", {
              test_account: true, collection: active === selected.id ? null : selected.id,
            }, csrf);
            await list();
          })}>{active === selected.id ? "Disable monitored preservation" : "Preserve future monitored mail"}</button>
      </div>
      <form className="mailbox-actions" onSubmit={event => {
        event.preventDefault();
        const form = event.currentTarget;
        const file = new FormData(form).get("eml");
        if (!(file instanceof File) || !file.size) return;
        void run(async () => {
          const response = await fetch("/api/v1/mailboxes/" + path + "/eml", {
            method: "POST", credentials: "same-origin", body: file,
            headers: { "Content-Type": "message/rfc822", "X-Mailbox-CSRF": csrf ?? "",
              "X-Evidence-Filename": encodeURIComponent(file.name) },
          });
          if (!response.ok) throw new Error("The vault could not preserve the EML. Check its format and size.");
          form.reset();
          await open(selected.id);
        });
      }}>
        <label>Local EML <input name="eml" type="file" accept=".eml,message/rfc822" required /></label>
        <button disabled={!csrf || busy || selected.status === "closed"}>Preserve EML</button>
      </form>
      <div className="mailbox-actions">
        <label>Action purpose <input maxLength={240} value={reason}
          onChange={event => setReason(event.target.value)} /></label>
        <button type="button" disabled={needsReason} onClick={() => void run(async () => {
          const result = await request<{custody_verified: boolean; items: {status: string}[]}>(
            path + "/verify", { reason }, csrf);
          await open(selected.id);
          if (result.custody_verified) {
            setNotice(result.items.filter(row => row.status === "verified").length + " of "
              + result.items.length + " evidence objects verified.");
          } else setError("The custody chain could not be verified.");
        })}>Verify collection</button>
        <button type="button" disabled={needsReason} onClick={() => void run(async () => {
          const result = await request<{sha256: string}>(path + "/manifest", { reason }, csrf);
          setNotice("Manifest SHA-256 " + result.sha256);
        })}>Create manifest</button>
        <button type="button" disabled={needsReason}
          onClick={() => void run(() => save(path + "/export", "traceon-evidence-" + selected.id + ".zip"))}>
          Export verified ZIP</button>
        <label>Investigation status <select value={selected.status} disabled={needsReason}
          onChange={event => {
            const status = event.target.value;
            void run(async () => { await request(path + "/status", {status, reason}, csrf); await list(); await open(selected.id); });
          }}>
          <option value="open">Open</option><option value="under_review">Under review</option>
          <option value="closed">Closed</option>
        </select></label>
      </div>
      {selected.items.length === 0 ? <p>No evidence preserved in this collection.</p> : <ul>{selected.items.map(entry => <li key={entry.id}>
        <button type="button" disabled={busy} onClick={() => void run(async () => {
          setItem(await request<ItemDetail>(path + "/items/" + entry.id, undefined, csrf));
        })}>{label(entry.kind)} · {entry.id.slice(0, 8)}</button>{" "}
        {entry.size} bytes · {label(entry.integrity)} · {stamp(entry.stored)}
        {" · "}{entry.acquisition ? "Acquisition " + entry.acquisition : "Local EML"}
        <div><code>{entry.digest}</code></div>
      </li>)}</ul>}
      {selected.next_offset !== null && <button type="button" disabled={busy}
        onClick={() => void run(() => open(selected.id, selected.next_offset!))}>Next evidence objects</button>}
      {item && <section aria-label="Evidence details">
        <h6>Evidence <code>{item.metadata.id}</code></h6>
        <p>{item.metadata.representation} · Acquired {item.metadata.acquired} · Retain until {stamp(item.retain_until)}</p>
        <div className="mailbox-actions">
          <button type="button" disabled={needsReason || item.restricted} onClick={() => void run(() =>
            save(path + "/items/" + item.metadata.id + "/download", "evidence-" + item.metadata.id + ".bin"))}>Download</button>
          <button type="button" disabled={needsReason} onClick={() => void run(async () => {
            const result = await request<{restricted: boolean}>(path + "/items/" + item.metadata.id + "/policy",
              {reason, restricted: !item.restricted}, csrf);
            setItem({...item, restricted: result.restricted});
          })}>{item.restricted ? "Allow downloads" : "Restrict downloads"}</button>
          {["review", "flag", "transfer"].map(action => <button key={action} type="button"
            disabled={needsReason} onClick={() => void run(async () => {
              await request(path + "/items/" + item.metadata.id + "/review", {reason, action}, csrf);
              setItem(await request<ItemDetail>(path + "/items/" + item.metadata.id, undefined, csrf));
            })}>{action === "transfer" ? "Record transfer" : label(action)}</button>)}
        </div>
        <ol>{item.history.map(row => <li key={row.entry.id}>{stamp(row.entry.stamp)} · {label(row.entry.kind)}
          {" · "}{row.entry.reason} {typeof row.entry.details.status === "string" && " · " + row.entry.details.status}</li>)}</ol>
      </section>}
      <button type="button" disabled={busy} onClick={() => void run(() => readCustody())}>Verify and view chain of custody</button>
      {custody && <><p>Custody chain {custody.verified ? "verified" : "failed verification"}</p>
        <ol>{custody.items.map(row => <li key={row.entry.id}>{stamp(row.entry.stamp)} · {row.entry.actor} · {label(row.entry.kind)}
          {" · "}{row.entry.reason} · <code>{row.hash.slice(0, 12)}</code></li>)}</ol>
        {custody.next_offset !== null && <button type="button" disabled={busy}
          onClick={() => void run(() => readCustody(custody.next_offset!))}>Next custody events</button>}
      </>}
      <form className="mailbox-actions" onSubmit={event => { event.preventDefault(); void run(() => readTimeline()); }}>
        <label>Timeline event type <input value={filter} maxLength={40} pattern="[A-Za-z_]*"
          onChange={event => setFilter(event.target.value)} placeholder="e.g. EVIDENCE_VERIFIED" /></label>
        <label>Evidence ID <input value={timelineEvidence} maxLength={32} pattern="[0-9a-f]{32}"
          onChange={event => setTimelineEvidence(event.target.value)} /></label>
        <label>From <input type="datetime-local" value={timelineStart}
          onChange={event => setTimelineStart(event.target.value)} /></label>
        <label>Until <input type="datetime-local" value={timelineEnd}
          onChange={event => setTimelineEnd(event.target.value)} /></label>
        <label><input type="checkbox" checked={descending}
          onChange={event => setDescending(event.target.checked)} /> Newest first</label>
        <button disabled={busy}>View timeline</button>
      </form>
      {timeline && <><ol>{timeline.items.map(row => <li key={row.id}>
        {row.time ? new Date(row.time).toLocaleString() : "Time unknown"}
        {" · "}{row.description} · {label(row.source)} · {row.module}
        {typeof row.original === "string" && <p>Recorded value {row.original}</p>}
      </li>)}</ol>{timeline.items.length === 0 && <p>No matching timeline events.</p>}
        {timeline.next_offset !== null && <button type="button" disabled={busy}
          onClick={() => void run(() => readTimeline(timeline.next_offset!))}>Next timeline events</button>}</>}
    </>}
  </section>;
}
