import { useEffect, useState } from "react";
import { formatStatus as label } from "./api";
import Attachments, { AttachmentConsent, type AttachmentRef } from "./Attachments";
import Infrastructure, { InfrastructureConsent, type InfrastructureRef } from "./Infrastructure";
import ForensicAnalysis, { ForensicConsent, type ForensicRef } from "./ForensicAnalysis";

type Transport = "gmail_history" | "graph_delta" | "imap_poll" | "imap_idle"
  | "gmail_pubsub" | "graph_webhook";
export type Observations = {
  content?: { score?: number; reason?: string };
  url?: { max?: number; status?: string };
  metadata?: { observations?: { rule_id: string; status: string }[] };
  fusion?: { score?: number; explanation?: { top?: { feature: string; contribution: number }[] } };
};
type Change = { id: string; state: string; kind: string; at: string; detail: {
  retrieval_ms?: number; parse_ms?: number; inference_ms?: number | null; queue_wait_ms?: number;
  reason?: string; version?: string; discovered?: number; observations?: Observations;
  forensic?: ForensicRef;
  infrastructure?: InfrastructureRef;
  attachments?: AttachmentRef;
} };
type Snapshot = {
  state: string; enabled: boolean; experimental: boolean; transport: Transport;
  baseline: string | null; last_sync: string | null; heartbeat: string | null;
  next_sync: string | null; coverage_gap: string | null; error: string | null;
  counts: Record<string, number>; events: Change[]; cursor: string;
};
type Props = {
  id: string; csrf?: string; research: boolean;
  request: <T>(path: string, body?: unknown, csrf?: string) => Promise<T>;
};

const transports: Record<Transport, string> = {
  gmail_history: "Gmail history polling", graph_delta: "Microsoft Graph Inbox delta polling",
  imap_poll: "IMAP UID polling", imap_idle: "IMAP IDLE and UID reconciliation",
  gmail_pubsub: "Gmail Pub/Sub and history reconciliation",
  graph_webhook: "Graph webhook and delta reconciliation",
};
const date = (value: string | null) => value ? new Date(value).toLocaleString() : "Unavailable";

export function ObservationsView({ data }: { data: Observations }) {
  return <details><summary>Research observations</summary>
    <p>Content score {data.content?.score?.toFixed(4) ?? "Unavailable"}
      {" · "}URL maximum {data.url?.max?.toFixed(4) ?? "Unavailable"}
      {" · "}Combined score {data.fusion?.score?.toFixed(4) ?? "Unavailable"}</p>
    {data.fusion?.explanation?.top?.map(item =>
      <p key={item.feature}>{label(item.feature)} · {item.contribution.toFixed(4)}</p>)}
    {data.metadata?.observations?.map(item =>
      <p key={item.rule_id}>{label(item.rule_id)} · {label(item.status)}</p>)}
  </details>;
}

export default function Monitoring({ id, csrf, research, request }: Props) {
  const path = id + "/monitor";
  const [view, setView] = useState<Snapshot>();
  const [recent, setRecent] = useState<Change[]>([]);
  const [consent, setConsent] = useState(false);
  const [experimental, setExperimental] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [streaming, setStreaming] = useState(false);

  useEffect(() => {
    let active = true;
    let cursor = "0";
    let failures = 0;
    let socket: WebSocket | undefined;
    let retry: number | undefined;

    function show(snapshot: Snapshot, initial: boolean) {
      cursor = snapshot.cursor;
      setView(snapshot);
      setRecent(previous => {
        const entries = new Map<string, Change>();
        if (!initial) previous.forEach(item => entries.set(item.id, item));
        snapshot.events.forEach(item => entries.set(item.id, item));
        return [...entries.values()].slice(-20);
      });
    }

    function schedule() {
      if (!active) return;
      failures += 1;
      setStreaming(false);
      retry = window.setTimeout(() => void load(false), Math.min(15000, 1000 * 2 ** failures));
    }

    async function load(initial: boolean) {
      try {
        const snapshot = await request<Snapshot>(path + (initial ? "" : "?after=" + cursor));
        if (!active) return;
        show(snapshot, initial);
        setError("");
        const url = new URL("/api/v1/mailboxes/" + path + "/stream", window.location.origin);
        url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        url.searchParams.set("after", cursor);
        socket = new WebSocket(url);
        socket.onmessage = event => {
          if (!active) return;
          show(JSON.parse(String(event.data)) as Snapshot, false);
          failures = 0;
          setStreaming(true);
        };
        socket.onclose = schedule;
        socket.onerror = () => socket?.close();
      } catch (cause) {
        if (!active) return;
        setError(cause instanceof Error ? cause.message : "Monitoring status is unavailable.");
        if (!(cause instanceof Error) || !cause.message.includes("session expired")) schedule();
      }
    }

    void load(true);
    return () => {
      active = false;
      window.clearTimeout(retry);
      socket?.close();
    };
  }, [path, request]);

  async function change(action: "start" | "pause" | "resume") {
    setBusy(true);
    setError("");
    try {
      setView(await request<Snapshot>(path + "/" + action,
        action === "start" ? { test_account: true, experimental } : {}, csrf));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Monitoring request failed.");
    } finally {
      setBusy(false);
    }
  }

  return <section className="monitoring-panel" aria-label="Inbox monitoring">
    <h3>Inbox monitoring</h3>
    <ForensicConsent mailbox={id} request={request} csrf={csrf} />
    <InfrastructureConsent mailbox={id} request={request} csrf={csrf} />
    <AttachmentConsent mailbox={id} request={request} csrf={csrf} />
    {error && <p role="alert" className="error-banner">{error}</p>}
    {!view ? <p>Loading monitoring status…</p> : <>
      <p role="status"><strong>{label(view.state)}</strong> · {transports[view.transport]}
        {view.enabled && (streaming ? " · Live updates connected" : " · Reconnecting updates")}</p>
      {view.state === "disabled" && <>
        <label><input type="checkbox" checked={consent}
          onChange={event => setConsent(event.target.checked)} />
          Monitor this dedicated test Inbox in the background</label>
        <label><input type="checkbox" checked={experimental} disabled={!research}
          onChange={event => setExperimental(event.target.checked)} />
          Experimental advisory analysis {research ? "" : "(unavailable)"}</label>
        <button disabled={busy || !consent} onClick={() => void change("start")}>Start monitoring</button>
      </>}
      {view.enabled && <button disabled={busy} onClick={() => void change("pause")}>Pause monitoring</button>}
      {view.state === "paused" && <button disabled={busy}
        onClick={() => void change("resume")}>Resume monitoring</button>}
      {view.coverage_gap && <p role="alert">Coverage gap · {label(view.coverage_gap)}.</p>}
      {view.error && <p>Last issue · {label(view.error)}.</p>}
      <p>Baseline {date(view.baseline)} · Last sync {date(view.last_sync)}
        {" · "}Heartbeat {date(view.heartbeat)} · Next sync {date(view.next_sync)}</p>
      <p>{view.experimental ? "Experimental advisory analysis enabled" : "Acquisition only"}</p>
      <dl className="monitoring-counts">{Object.entries(view.counts).map(([state, count]) =>
        <div key={state}><dt>{label(state)}</dt><dd>{count}</dd></div>)}</dl>
      {recent.length > 0 && <details><summary>Recent monitoring events</summary>
        <ul>{[...recent].reverse().map(item =>
          <li key={item.id}>{date(item.at)} · {label(item.kind)} · {label(item.state)}
            {item.detail.version && " · " + item.detail.version}
            {item.detail.reason && " · " + label(item.detail.reason)}
            {item.detail.retrieval_ms !== undefined && " · Retrieval " + item.detail.retrieval_ms + " ms"}
            {item.detail.parse_ms !== undefined && " · Parse " + item.detail.parse_ms + " ms"}
            {item.detail.inference_ms != null && " · Inference " + item.detail.inference_ms + " ms"}
            {item.detail.observations && item.detail.version &&
              <ObservationsView data={item.detail.observations} />}
            {item.detail.forensic && <ForensicAnalysis mailbox={id} request={request}
              result={item.detail.forensic} />}
            {item.detail.infrastructure && <Infrastructure mailbox={id} request={request}
              result={item.detail.infrastructure} />}
            {item.detail.attachments && <Attachments mailbox={id} request={request}
              result={item.detail.attachments} />}
          </li>)}</ul>
      </details>}
    </>}
  </section>;
}
