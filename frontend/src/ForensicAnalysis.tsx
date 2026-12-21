import { useEffect, useState } from "react";
import { formatStatus } from "./api";

export type ForensicRef = { id?: string; status: string };
type Claim = {
  mechanism: string; index: number; header: string; status: string; source: string;
  trust: string; observed_at: string | null;
};
type Signature = {
  index: number; domain: string | null; algorithm: string | null; status: string;
  reason: string; signed_headers: string[];
};
type Assessment = { status: string; reason: string };
type Report = {
  parser: string; policy: string; defects: string[];
  provenance: {
    acquired_at: string; analysed_at: string; header_size: number | null;
    header_sha256: string | null; acquisition_sha256: string; representation: string;
  };
  identity: {
    author_status: string; author_domain: string | null;
    fields: Record<string, { index: number; status: string; domains?: string[] }[]>;
  };
  authentication: {
    reported: Claim[]; spf: Assessment; dmarc: Assessment;
    dkim: { signatures: Signature[] }; arc: Assessment & { structure: string; defects: string[] };
  };
  routing: {
    hops: { index: number; claimed_from: string | null; claimed_by: string | null;
      peer: string | null; time: { utc: string; offset: string } | null;
      trust: string; warnings: string[] }[];
    indicators: { address: string; field_index: number; role: string; classification: string;
      exclusion_reason: string | null; eligible: boolean }[];
  };
  findings: { code: string; explanation: string; strength: string; field_indices: number[];
    uncertainty: string }[];
};

export type ForensicRequest = <T>(path: string, body?: unknown, csrf?: string) => Promise<T>;

export function ForensicConsent({ mailbox, request, csrf }: {
  mailbox: string; request: ForensicRequest; csrf?: string;
}) {
  const [enabled, setEnabled] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const [issue, setIssue] = useState("");
  const path = mailbox + "/forensics";
  useEffect(() => {
    let current = true;
    void request<{ enabled: boolean }>(path).then(result => {
      if (current) setEnabled(result.enabled);
    }).catch(() => { if (current) setIssue("Forensic settings unavailable."); });
    return () => { current = false; };
  }, [path, request]);
  async function change(value: boolean) {
    setBusy(true);
    setIssue("");
    try {
      const result = await request<{ enabled: boolean }>(path, { test_account: true, enabled: value }, csrf);
      setEnabled(result.enabled);
    } catch (cause) {
      setIssue(cause instanceof Error ? cause.message : "Forensic settings unavailable.");
    } finally {
      setBusy(false);
    }
  }
  return <div>
    <label>
      <input type="checkbox" checked={enabled === true} disabled={busy || enabled === undefined}
        onChange={event => void change(event.target.checked)} />
      Header forensics for future test messages
    </label>
    {issue && <p role="alert">{issue}</p>}
  </div>;
}

const when = (time: string) => new Date(time).toLocaleString();

function Findings({ report }: { report: Report }) {
  const auth = report.authentication;
  return <div className="monitoring-panel">
    <p><strong>Author domain</strong> {report.identity.author_domain ?? "Unknown"}
      {" · "}{formatStatus(report.identity.author_status)}</p>
    <p>{report.parser} · {report.policy} · {formatStatus(report.provenance.representation)}</p>
    <p>Acquired {when(report.provenance.acquired_at)} · Analysed {when(report.provenance.analysed_at)}</p>
    <details><summary>Header provenance</summary>
      <p>Header SHA-256 {report.provenance.header_sha256 ?? "Unavailable"}</p>
      <p>Acquisition SHA-256 {report.provenance.acquisition_sha256}</p>
      <p>Exact header bytes were held in memory during analysis.</p>
      {report.defects.length > 0 && <p>{report.defects.map(formatStatus).join(", ")}</p>}
      <ul>{Object.entries(report.identity.fields).flatMap(([name, entries]) => entries.map(entry =>
        <li key={entry.index}>Field {entry.index} · {name} · {formatStatus(entry.status)}
          {entry.domains?.length ? " · " + entry.domains.join(", ") : ""}</li>))}</ul>
    </details>
    <h4>Authentication</h4>
    <p>Independent SPF {formatStatus(auth.spf.status)} · {formatStatus(auth.spf.reason)}</p>
    <p>Independent DMARC {formatStatus(auth.dmarc.status)} · {formatStatus(auth.dmarc.reason)}</p>
    <p>ARC structure {formatStatus(auth.arc.structure)} · Verification {formatStatus(auth.arc.status)}</p>
    {auth.arc.defects.length > 0 && <p>{auth.arc.defects.map(formatStatus).join(", ")}</p>}
    {auth.dkim.signatures.length === 0 && <p>DKIM signatures unavailable.</p>}
    <ul>{auth.dkim.signatures.map(item => <li key={item.index}>
      DKIM field {item.index} · {item.domain ?? "Unknown domain"} · {item.algorithm ?? "Unknown algorithm"}
      {" · "}{formatStatus(item.status)} · {formatStatus(item.reason)}
      {item.signed_headers.length > 0 && <div>Signed headers {item.signed_headers.join(", ")}</div>}
    </li>)}</ul>
    <h4>Reported authentication</h4>
    {auth.reported.length === 0 && <p>No reported results were parsed.</p>}
    <ul>{auth.reported.map((item, order) => <li key={item.index + "-" + order}>
      {item.mechanism.toUpperCase()} · Field {item.index} · {formatStatus(item.status)}
      {" · "}{formatStatus(item.source)} · {formatStatus(item.trust)}
      {item.observed_at && " · " + when(item.observed_at)}
    </li>)}</ul>
    <h4>Relay claims</h4>
    {report.routing.hops.length === 0 && <p>No relay fields were parsed.</p>}
    <ol>{report.routing.hops.map(hop => <li key={hop.index}>
      Field {hop.index} · {hop.claimed_from ?? "Unknown"} → {hop.claimed_by ?? "Unknown"}
      {" · "}{hop.peer ?? "Unknown IP"} · {formatStatus(hop.trust)}
      {hop.time && " · Claimed time " + when(hop.time.utc) + " (UTC offset " + hop.time.offset + ")"}
      {hop.warnings.length > 0 && <div>{hop.warnings.map(formatStatus).join(", ")}</div>}
    </li>)}</ol>
    <h4>IP candidates</h4>
    {report.routing.indicators.length === 0 && <p>No IP candidates were parsed.</p>}
    <ul>{report.routing.indicators.map(item => <li key={item.address + "-" + item.field_index}>
      {item.address} · Field {item.field_index} · {formatStatus(item.role)}
      {" · "}{formatStatus(item.classification)}
      {" · "}{item.eligible ? "Eligible for later enrichment" : "Excluded · " +
        formatStatus(item.exclusion_reason ?? "unknown")}
    </li>)}</ul>
    <h4>Advisory findings</h4>
    {!report.findings.length && <p>No advisory rules matched the available evidence.</p>}
    <ul>{report.findings.map((rule, order) => <li key={rule.code + "-" + order}>
      <strong>{formatStatus(rule.code)}</strong> · {formatStatus(rule.strength)}
      <div>{rule.explanation} {rule.uncertainty}</div>
      {rule.field_indices.length > 0 && <div>Fields {rule.field_indices.join(", ")}</div>}
    </li>)}</ul>
  </div>;
}

export default function ForensicAnalysis({ mailbox, result, request }: {
  mailbox: string; result: ForensicRef; request: ForensicRequest;
}) {
  const [report, setReport] = useState<Report>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function load() {
    if (!result.id) return;
    setError("");
    setBusy(true);
    try {
      setReport(await request<Report>(mailbox + "/forensics/" + result.id));
    } catch (cause) {
      setReport(undefined);
      setError(cause instanceof Error ? cause.message : "Forensic details unavailable.");
    } finally {
      setBusy(false);
    }
  }
  if (!result.id) return <p>Forensic analysis unavailable.</p>;
  return <div>
    <button type="button" disabled={busy} aria-expanded={!!report}
      onClick={() => report ? setReport(undefined) : void load()}>
      {report ? "Hide forensic analysis" : "Forensic analysis"}
    </button>
    {error && <p role="alert">{error}</p>}
    {report && <Findings report={report} />}
  </div>;
}
