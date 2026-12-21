import { useEffect, useState } from "react";
import { ObservationsView, type Observations } from "./Monitoring";
import Attachments, { type AttachmentRef } from "./Attachments";
import Infrastructure, { type InfrastructureRef } from "./Infrastructure";
import { formatStatus as label } from "./api";
import ForensicAnalysis, { type ForensicRef } from "./ForensicAnalysis";

export type AccountSummary = {
  id: string; label: string | null; provider: string; monitor: string; status: string;
  transport: string | null; last_sync: string | null; heartbeat: string | null;
  queue_age_seconds: number | null; pending: number; experimental: boolean; enabled: boolean;
};
type Change = {
  id: string; mailbox: string; label: string | null; provider: string; kind: string;
  state: string; at: string; detail: { retrieval_ms?: number; observations?: Observations; forensic?: ForensicRef;
    infrastructure?: InfrastructureRef; attachments?: AttachmentRef };
};
type Snapshot = {
  counts: Record<string, number>; mailboxes: AccountSummary[]; events: Change[];
  cursor: string; older: string | null;
};
type Request = <T>(path: string, body?: unknown, csrf?: string) => Promise<T>;

const date = (value: string | null) => value ? new Date(value).toLocaleString() : "Unavailable";

export default function MailboxOverview({ accounts, request, onSummary, onExpired }: {
  accounts: { id: string; name: string }[]; request: Request;
  onSummary: (rows: AccountSummary[]) => void; onExpired: () => void;
}) {
  const [chosen, setChosen] = useState("");
  const filter = accounts.some(account => account.id === chosen) ? chosen : "";
  return <section className="monitoring-panel" aria-labelledby="activity-heading">
    <h3 id="activity-heading">Mailbox activity</h3>
    <label>Mailbox <select value={filter} onChange={event => setChosen(event.target.value)}>
      <option value="">All authorized mailboxes</option>
      {accounts.map(account => <option key={account.id} value={account.id}>{account.name}</option>)}
    </select></label>
    <Activity key={filter} mailbox={filter} request={request} onSummary={onSummary} onExpired={onExpired} />
  </section>;
}

function Activity({ mailbox, request, onSummary, onExpired }: {
  mailbox: string; request: Request; onSummary: (rows: AccountSummary[]) => void;
  onExpired: () => void;
}) {
  const [view, setView] = useState<Snapshot>();
  const [entries, setEntries] = useState<Change[]>([]);
  const [older, setOlder] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [error, setError] = useState("");
  const [live, setLive] = useState(false);
  const query = mailbox ? "mailbox=" + mailbox : "";

  useEffect(() => {
    let active = true;
    let cursor = "0";
    let retry: number | undefined;
    let socket: WebSocket | undefined;
    function show(snapshot: Snapshot, initial: boolean) {
      if (!active) return;
      cursor = snapshot.cursor;
      setView(snapshot);
      onSummary(snapshot.mailboxes);
      if (initial) setOlder(snapshot.older);
      setEntries(previous => {
        const unique = new Map((initial ? [] : previous).map(item => [item.id, item]));
        snapshot.events.forEach(item => unique.set(item.id, item));
        const all = [...unique.values()];
        return all.slice(-150);
      });
    }
    function retryLater() {
      if (!active) return;
      setLive(false);
      retry = window.setTimeout(() => void load(false), 2000);
    }
    async function load(initial: boolean) {
      try {
        const params = new URLSearchParams(query);
        if (!initial) params.set("after", cursor);
        const snapshot = await request<Snapshot>("overview?" + params);
        if (!active) return;
        show(snapshot, initial);
        setError("");
        params.set("after", cursor);
        const address = new URL("/api/v1/mailboxes/overview/stream?" + params, location.origin);
        address.protocol = location.protocol === "https:" ? "wss:" : "ws:";
        socket = new WebSocket(address);
        socket.onmessage = event => {
          if (!active) return;
          show(JSON.parse(String(event.data)) as Snapshot, false);
          setLive(true);
        };
        socket.onclose = retryLater;
        socket.onerror = () => socket?.close();
      } catch (cause) {
        if (!active) return;
        const message = cause instanceof Error ? cause.message : "Mailbox activity unavailable.";
        setError(message);
        if (message.includes("session expired")) {
          setView(undefined);
          setEntries([]);
          onExpired();
        } else retryLater();
      }
    }
    void load(true);
    return () => {
      active = false;
      window.clearTimeout(retry);
      socket?.close();
    };
  }, [query, request, onSummary, onExpired]);

  async function previous() {
    if (!older) return;
    setLoadingOlder(true);
    try {
      const params = new URLSearchParams(query);
      params.set("before", older);
      const page = await request<Snapshot>("overview?" + params);
      setEntries(current => {
        const unique = new Map(page.events.map(item => [item.id, item]));
        current.forEach(item => unique.set(item.id, item));
        return [...unique.values()].slice(0, 150);
      });
      setOlder(page.older);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Earlier activity is unavailable.");
    } finally {
      setLoadingOlder(false);
    }
  }

  return <>
    {error && <p role="alert">{error}</p>}
    {!view && !error && <p role="status">Loading mailbox activity…</p>}
    {view && <>
      <p role="status">{live ? "Live updates connected" : "Reconnecting live updates"}</p>
      <dl className="monitoring-counts">{Object.entries(view.counts).map(([key, total]) =>
        <div key={key}><dt>{label(key)}</dt><dd>{total}</dd></div>)}</dl>
      {!entries.length && <p>No committed activity for this selection.</p>}
      <ul className="monitoring-feed">{[...entries].reverse().map(item => <li key={item.id}>
        <strong>{item.label || item.provider + " " + item.mailbox.slice(-6)}</strong>
        {" · "}{date(item.at)} · {label(item.state)}
        {item.detail.retrieval_ms !== undefined && " · Retrieval " + item.detail.retrieval_ms + " ms"}
        {item.detail.observations && Object.keys(item.detail.observations).length > 0 &&
          <ObservationsView data={item.detail.observations} />}
        {item.detail.forensic && <ForensicAnalysis mailbox={item.mailbox} request={request}
          result={item.detail.forensic} />}
        {item.detail.infrastructure && <Infrastructure mailbox={item.mailbox} request={request}
          result={item.detail.infrastructure} />}
        {item.detail.attachments && <Attachments mailbox={item.mailbox} request={request}
          result={item.detail.attachments} />}
      </li>)}</ul>
      {older && entries.length < 150 &&
        <button type="button" disabled={loadingOlder} onClick={() => void previous()}>
          {loadingOlder ? "Loading earlier activity…" : "Show earlier activity"}
        </button>}
    </>}
  </>;
}
