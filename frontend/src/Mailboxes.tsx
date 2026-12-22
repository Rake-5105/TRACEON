import { useCallback, useEffect, useState } from "react";
import Insights from "./Insights";
import EvidenceVault from "./EvidenceVault";
import LocalResponse from "./LocalResponse";
import Monitoring from "./Monitoring";
import Attachments, { type AttachmentRef } from "./Attachments";
import Infrastructure, { type InfrastructureRef } from "./Infrastructure";
import ForensicAnalysis, { type ForensicRef } from "./ForensicAnalysis";
import { formatStatus as label } from "./api";
import MailboxOverview, { type AccountSummary } from "./MailboxOverview";

type Provider = "gmail" | "graph" | "imap";
type Connection = { id: string; provider: Provider; status: string; label?: string | null };
type Selection = { handle: string; received: string | null; unread: boolean | null };
type Session = {
  enabled: boolean;
  authenticated: boolean;
  providers: Record<Provider, boolean>;
  csrf?: string;
  session_expires_at?: number;
  research?: boolean;
  connections?: Connection[];
  imap_profiles?: string[];
};
type Signal = { score?: number | null; max?: number | null; evaluated?: number; status?: string };
type Prediction = {
  state: string;
  content?: Signal;
  url?: Signal;
  fusion?: Signal;
  metadata?: { observations?: { rule_id: string; status: string; reason: string }[] };
};
type Acquisition = {
  duplicate: boolean;
  forensic?: ForensicRef | null;
  infrastructure?: InfrastructureRef | null;
  attachments?: AttachmentRef | null;
  evidence?: { status: string; ids?: string[] } | null;
  byte_count: number;
  privacy_mode: string;
  analysis: { status: string; prediction?: Prediction };
  timing_ms: { acquisition: number; parsing: number; inference: number | null };
};

const providers: Record<Provider, string> = {
  gmail: "Gmail and Google Workspace",
  graph: "Outlook and Microsoft 365",
  imap: "Generic IMAP",
};
const statuses: Record<string, string> = {
  "mailbox-connected": "Mailbox connected.",
  "mailbox-already-connected": "This mailbox is already connected. Use List inbox.",
  "mailbox-identity-mismatch": "Choose the same mailbox when renewing this connection.",
  "mailbox-denied": "Provider consent was denied.",
  "mailbox-expired": "The connection request expired. Start again.",
  "mailbox-login-required": "Sign in locally and start the connection again.",
  "mailbox-unavailable": "Mailbox authorization is unavailable. Check the local provider setup.",
  "mailbox-throttled": "The provider asked you to retry later.",
  selection_expired: "This selection expired. List the inbox again.",
  reauthorization_required: "Provider access expired or was revoked. Connect again.",
  provider_permission_denied: "The provider denied read permission.",
  owner_login_required: "Your local session expired. Sign in again.",
  login_denied: "The local username or password did not match.",
  origin_denied: "Open the configured local browser address.",
  provider_unavailable: "The provider is currently unavailable.",
  invalid_mime: "The provider returned a message the safe parser could not process.",
  message_too_large: "The message exceeds the local byte limit.",
  mailbox_disconnected: "This mailbox is disconnected.",
  mailbox_already_connected: "This mailbox already has a saved connection. Use its mailbox controls.",
  provider_not_configured: "Configure this provider locally first.",
  monitor_limit_reached: "The active mailbox limit is reached. Pause one before starting another.",
  mailbox_selection_required: "Use Reauthorize on the mailbox you want to restore.",
  research_not_enabled: "Enable the pinned research bundle in the protected local settings first.",
};

async function mailbox<T>(path: string, body?: unknown, csrf?: string): Promise<T> {
  const response = await fetch("/api/v1/mailboxes/" + path, {
    credentials: "same-origin",
    headers: {
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(csrf ? { "X-Mailbox-CSRF": csrf } : {}),
    },
    ...(body !== undefined ? {
      method: "POST",
      body: JSON.stringify(body),
    } : {}),
  });
  if (!response.ok) {
    let code: string | undefined;
    try {
      const payload = await response.json() as { error?: { code?: string } };
      code = payload.error?.code;
    } catch {
      code = undefined;
    }
    const delay = response.headers.get("Retry-After");
    throw new Error(delay ? "Try again in " + delay + " seconds."
      : (code && statuses[code]) || "Mailbox request failed. Check the local setup.");
  }
  return await response.json() as T;
}

function formatScore(value: number | null | undefined): string {
  return value == null ? "Unavailable" : value.toFixed(4);
}

export default function Mailboxes() {
  const [session, setSession] = useState<Session>();
  const [provider, setProvider] = useState<Provider>("gmail");
  const [profile, setProfile] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [experimental, setExperimental] = useState(false);
  const [forensic, setForensic] = useState(false);
  const [infrastructure, setInfrastructure] = useState(false);
  const [scanAttachments, setScanAttachments] = useState(false);
  const [evidenceCollection, setEvidenceCollection] = useState("");
  const [attachmentOcr, setAttachmentOcr] = useState(false);
  const [inboxLimit, setInboxLimit] = useState(5);
  const [active, setActive] = useState("");
  const [expanded, setExpanded] = useState("");
  const [summaries, setSummaries] = useState<Record<string, AccountSummary>>({});
  const onSummary = useCallback((rows: AccountSummary[]) => setSummaries(previous => ({
    ...previous, ...Object.fromEntries(rows.map(row => [row.id, row])),
  })), []);
  const [messages, setMessages] = useState<Selection[]>();
  const [choice, setChoice] = useState("");
  const [result, setResult] = useState<Acquisition>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState(() => statuses[window.location.hash.slice(1)] ?? "");
  const [error, setError] = useState("");

  const sync = useCallback(async () => setSession(await mailbox<Session>("session")), []);
  const expire = useCallback(() => {
    setSession(previous => previous && { ...previous, authenticated: false, connections: [] });
    setActive(""); setExpanded(""); setSummaries({}); setMessages(undefined); setResult(undefined);
  }, []);
  useEffect(() => {
    if (window.location.hash.startsWith("#mailbox-")) {
      window.history.replaceState(null, "", window.location.pathname);
    }
    const request = window.setTimeout(() => {
      void sync().catch(() => setError("Mailbox settings are unavailable."));
    }, 0);
    return () => window.clearTimeout(request);
  }, [sync]);

  async function run(task: () => Promise<void>) {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await task();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Mailbox request failed.");
      if (cause instanceof Error && [
        statuses.owner_login_required,
        statuses.reauthorization_required,
        statuses.mailbox_disconnected,
        statuses.mailbox_already_connected,
      ].includes(cause.message)) {
        setMessages(undefined);
        setChoice("");
        setResult(undefined);
        await sync().catch(() => undefined);
      }
    } finally {
      setBusy(false);
    }
  }

  const current = session?.connections?.find(c => c.id === active && c.status === "connected");
  const prediction = result?.analysis.prediction;
  return <section className="mailbox-panel" aria-labelledby="mailbox-heading">
    <h2 id="mailbox-heading">Mailbox connections</h2>
    <p>Read-only test acquisition. Message bodies remain in memory for parsing.</p>
    {error && <p role="alert" className="error-banner">{error}</p>}
    {message && <p role="status">{message}</p>}
    {!session && !error && <p role="status">Checking mailbox setup…</p>}
    {session && !session.enabled && <p role="status">
      Connectors are disabled. Follow the local Phase 06 setup guide to enable them.
    </p>}
    {session?.enabled && !session.authenticated && <form onSubmit={event => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = new FormData(form);
      const credentials = { username: data.get("username"), password: data.get("password") };
      form.reset();
      void run(async () => {
        await mailbox("login", credentials);
        await sync();
      });
    }}>
      <label>Local owner name <input name="username" autoComplete="username" required maxLength={64} /></label>
      <label>Local owner password <input name="password" type="password"
        autoComplete="current-password" required maxLength={128} /></label>
      <button disabled={busy} type="submit">Sign in locally</button>
    </form>}
    {session?.authenticated && <>
      {session.session_expires_at && <p className="muted">
        Local sign-in expires at {new Date(session.session_expires_at * 1000).toLocaleString()}.
        {" "}Local session expiry keeps your saved mailbox connection.
      </p>}
      <div className="mailbox-actions">
        <label>Provider <select value={provider} onChange={e => setProvider(e.target.value as Provider)}>
          {(Object.keys(providers) as Provider[]).map(p => <option value={p} key={p}>
            {providers[p]}{session.providers[p] ? "" : " (setup needed)"}
          </option>)}
        </select></label>
        {provider === "imap" && <label>Local IMAP profile <select value={profile}
          onChange={e => setProfile(e.target.value)}>
          <option value="">Choose a profile</option>
          {session.imap_profiles?.map(value => <option key={value}>{value}</option>)}
        </select></label>}
        <label><input type="checkbox" checked={acknowledged} onChange={e => setAcknowledged(e.target.checked)} />
          I am using a dedicated test mailbox with harmless messages</label>
        <button type="button" disabled={busy || !acknowledged || !session.providers[provider] ||
          (provider === "imap" && !profile)} onClick={() => void run(async () => {
          const connected = await mailbox<{ authorization_url?: string }>("connect",
            { provider, profile: provider === "imap" ? profile : null, test_account: true, another: true },
            session.csrf);
          if (connected.authorization_url) {
            window.location.assign(connected.authorization_url);
          } else {
            await sync();
            setMessage("Mailbox connected.");
          }
        })}>Add mailbox</button>
        <button type="button" disabled={busy} onClick={() => void run(async () => {
          await mailbox("logout", {}, session.csrf);
          setActive(""); setExpanded(""); setSummaries({});
          setMessages(undefined); setResult(undefined); setChoice("");
          setExperimental(false); setAcknowledged(false);
          await sync();
        })}>Sign out locally</button>
      </div>
      {session.connections?.some(c => c.status === "connected") && <div className="mailbox-actions">
        <label>Inbox preview size <select value={inboxLimit} disabled={busy}
          onChange={e => setInboxLimit(Number(e.target.value))}>
          <option value={5}>5 messages</option>
          <option value={10}>10 messages</option>
        </select></label>
        <span className="muted">List inbox shows recent messages. Select one to acquire it.</span>
      </div>}
      {!session.connections?.length && <p>No connected mailbox.</p>}
      {!!session.connections?.length && <MailboxOverview request={mailbox} onSummary={onSummary} onExpired={expire}
        accounts={session.connections.map(connection => ({
          id: connection.id, name: connection.label ||
            providers[connection.provider] + " " + connection.id.slice(-6),
        }))} />}
      {session.connections?.map(connection => {
        const status = summaries[connection.id];
        const name = connection.label || providers[connection.provider] + " " + connection.id.slice(-6);
        return <div key={connection.id} className="monitoring-panel">
          <h3>{name}</h3>
          <p>{providers[connection.provider]} · {label(status?.status ?? connection.status)}
            {" · "}{label(status?.monitor ?? "disabled")}
            {status?.transport && " · " + label(status.transport)}</p>
          {status && <p>Last sync {status.last_sync ? new Date(status.last_sync).toLocaleString() : "Unavailable"}
            {" · "}Heartbeat {status.heartbeat ? new Date(status.heartbeat).toLocaleString() : "Unavailable"}
            {" · "}Pending {status.pending}
            {status.queue_age_seconds !== null && " · Oldest queued " + status.queue_age_seconds + " s"}
            {" · "}{status.experimental ? "Advisory analysis" : "Acquisition only"}</p>}
          <form className="mailbox-actions" onSubmit={event => {
            event.preventDefault();
            const value = new FormData(event.currentTarget).get("label");
            if (typeof value === "string") void run(async () => {
              await mailbox(connection.id + "/label", { label: value }, session.csrf);
              await sync();
            });
          }}>
            <label>Display label <input name="label" maxLength={80} required
              defaultValue={connection.label ?? ""} /></label>
            <button disabled={busy} type="submit">Save label</button>
          </form>
          <div className="mailbox-actions">
            {(status?.status ?? connection.status) === "connected" && <>
              <button type="button" aria-expanded={expanded === connection.id}
                onClick={() => setExpanded(expanded === connection.id ? "" : connection.id)}>
                Monitoring controls
              </button>
              <button type="button" disabled={busy} onClick={() => void run(async () => {
                setActive(connection.id); setResult(undefined); setMessages(undefined); setChoice("");
                setForensic(false);
                setInfrastructure(false);
                setScanAttachments(false);
                setEvidenceCollection("");
                setAttachmentOcr(false);
                const page = await mailbox<{ messages: Selection[] }>(
                  connection.id + "/inbox", { limit: inboxLimit }, session.csrf);
                setMessages(page.messages);
              })}>List inbox</button>
            </>}
            <button type="button" disabled={busy || !session.providers[connection.provider]}
              onClick={() => void run(async () => {
                if (!window.confirm("Renew access for the same dedicated test mailbox?")) return;
                const flow = await mailbox<{ authorization_url?: string }>(
                  connection.id + "/reauthorize",
                  { test_account: true, profile: connection.provider === "imap" ? profile || null : null },
                  session.csrf);
                if (flow.authorization_url) window.location.assign(flow.authorization_url);
                else await sync();
              })}>Reauthorize</button>
            <button type="button" disabled={busy || (status?.status ?? connection.status) === "disconnected"}
              onClick={() => void run(async () => {
                if (!window.confirm("Disconnect " + name + " and stop its monitoring?")) return;
                const response = await mailbox<{ subscription?: string }>(
                  connection.id + "/disconnect", {}, session.csrf);
                if (active === connection.id) {
                  setActive(""); setMessages(undefined); setResult(undefined); setChoice("");
                }
                await sync();
                setMessage(response.subscription === "subscription_cleanup_unverified"
                  ? "Disconnected locally. Provider subscription cleanup could not be verified."
                  : "Disconnected locally.");
              })}>Disconnect</button>
          </div>
          {expanded === connection.id && (status?.status ?? connection.status) === "connected" &&
            <>
              <Monitoring id={connection.id} csrf={session.csrf}
                research={!!session.research} request={mailbox} />
              <Insights id={connection.id} csrf={session.csrf} request={mailbox} />
              <EvidenceVault id={connection.id} csrf={session.csrf} request={mailbox} />
              {session.csrf && <LocalResponse id={connection.id} name={name}
                csrf={session.csrf} request={mailbox} />}
            </>}
        </div>;
      })}
      {current && messages && (messages.length === 0 ? <p role="status">Inbox preview is empty.</p> :
        <fieldset disabled={busy}>
          <legend>Select one test message</legend>
          {messages.map((item, i) => <label key={item.handle} className="message-row">
            <input type="radio" name="mailbox-message" value={item.handle}
              checked={choice === item.handle} onChange={() => { setResult(undefined); setChoice(item.handle); }} />
            Message {i + 1} · {item.received ? new Date(item.received).toLocaleString() : "Time unavailable"}
            {" · "}{item.unread === null ? "Read status unavailable" : item.unread ? "Unread" : "Read"}
          </label>)}
          <label><input type="checkbox" checked={forensic}
            onChange={event => setForensic(event.target.checked)} />
            Include header forensics for this message</label>
          <label><input type="checkbox" checked={infrastructure}
            onChange={event => setInfrastructure(event.target.checked)} />
            Include local infrastructure lookups for this message</label>
          <label><input type="checkbox" checked={scanAttachments}
            onChange={e => setScanAttachments(e.target.checked)} /> Scan attachments on this test message</label>
          <label><input type="checkbox" checked={attachmentOcr && scanAttachments} disabled={!scanAttachments}
            onChange={e => setAttachmentOcr(e.target.checked)} /> Include raster OCR</label>
          <label><input type="checkbox" checked={experimental} disabled={!session.research}
            onChange={e => setExperimental(e.target.checked)} />
            Experimental analysis {session.research ? "(optional)" : "(unavailable)"}</label>
          <label>Preserve in collection (optional) <input value={evidenceCollection} maxLength={32}
            placeholder="Test evidence collection ID" onChange={e => setEvidenceCollection(e.target.value)} /></label>
          <button type="button" disabled={!choice || (!!evidenceCollection && !/^[0-9a-f]{32}$/.test(evidenceCollection))}
            onClick={() => void run(async () => {
            setResult(undefined);
            setResult(await mailbox<Acquisition>(current.id + "/acquire",
              { handle: choice, experimental, forensic, infrastructure, attachments: scanAttachments,
                attachment_ocr: scanAttachments && attachmentOcr,
                evidence_collection: evidenceCollection || null }, session.csrf));
            setForensic(false);
            setInfrastructure(false);
            setScanAttachments(false);
            setAttachmentOcr(false);
            setEvidenceCollection("");
          })}>Analyse selected test message</button>
        </fieldset>)}
      {result && <div role="status">
        <p>{result.duplicate ? "Same content already recorded." : "Acquisition reference created."}
          {" "}{result.byte_count} bytes processed · {result.evidence ? "Evidence " + label(result.evidence.status)
            : "Transient test mode"}.</p>
        <p>Acquisition {result.timing_ms.acquisition} ms · Parsing {result.timing_ms.parsing} ms
          {result.timing_ms.inference !== null && <> · Analysis {result.timing_ms.inference} ms</>}</p>
        <p>Research analysis {result.analysis.status}</p>
        {result.forensic && active && <ForensicAnalysis mailbox={active} request={mailbox}
          key={result.forensic.id} result={result.forensic} />}
        {result.infrastructure && active && <Infrastructure mailbox={active} request={mailbox}
          key={result.infrastructure.id} result={result.infrastructure} />}
        {result.attachments && active && <Attachments mailbox={active} request={mailbox}
          key={result.attachments.id} result={result.attachments} />}
        {prediction && <>
          <strong>{prediction.state.replaceAll("_", " ")} · Experimental</strong>
          <p>Content {formatScore(prediction.content?.score)} · URL maximum {formatScore(prediction.url?.max)}
            {" · "}Combined {formatScore(prediction.fusion?.score)}</p>
          <details><summary>Metadata observations</summary>
            <ul>{prediction.metadata?.observations?.map(rule =>
              <li key={rule.rule_id}>{rule.rule_id} · {rule.status} · {rule.reason}</li>)}</ul>
          </details>
        </>}
      </div>}
    </>}
  </section>;
}
