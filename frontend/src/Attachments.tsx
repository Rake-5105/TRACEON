import { useEffect, useState } from "react";
import { formatStatus as label } from "./api";
import type { ForensicRequest } from "./ForensicAnalysis";

export type AttachmentRef = { id?: string; status: string };
type Preferences = { enabled: boolean; ocr: boolean };
type Part = {
  part: string; filename: string; declared: string; detected: string; status: string;
  inline: boolean; decoded?: number; sha256?: string; rules: string[];
  qr?: string[]; qr_status?: string; ocr_status?: string; ocr_words?: number;
  ocr_confidence?: number; pages?: number; pages_total?: number;
};
type Report = {
  status: string; analyzer: string; antivirus?: string; coverage_limited?: boolean;
  parts?: Part[]; urls?: { part: string; method: string; page?: number; status: string;
    host?: string; scheme?: string; url_group?: number }[];
};

export function AttachmentConsent({ mailbox, request, csrf }: {
  mailbox: string; request: ForensicRequest; csrf?: string;
}) {
  const [pref, setPref] = useState<Preferences>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const path = mailbox + "/attachments";
  useEffect(() => {
    let active = true;
    void request<Preferences>(path).then(value => {
      if (active) setPref(value);
    }).catch(() => { if (active) setError("Attachment preferences unavailable."); });
    return () => { active = false; };
  }, [path, request]);
  async function change(enabled: boolean, ocr: boolean) {
    setBusy(true);
    setError("");
    try {
      setPref(await request<Preferences>(path, { enabled, ocr, test_account: true }, csrf));
    } catch {
      setError("Attachment preferences could not be saved.");
    } finally {
      setBusy(false);
    }
  }
  return <div>
    <label><input type="checkbox" checked={pref?.enabled ?? false} disabled={!pref || busy}
      onChange={e => void change(e.target.checked, pref?.ocr ?? false)} /> Static attachment scan for future test mail</label>
    <label><input type="checkbox" checked={pref?.ocr ?? false} disabled={!pref?.enabled || busy}
      onChange={e => void change(true, e.target.checked)} /> OCR for raster images</label>
    {error && <p role="alert">{error}</p>}
  </div>;
}

export default function Attachments({ mailbox, result, request }: {
  mailbox: string; result: AttachmentRef; request: ForensicRequest;
}) {
  const [data, setData] = useState<Report>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function load() {
    setBusy(true);
    setError("");
    try {
      setData(await request<Report>(mailbox + "/attachments/" + result.id));
    } catch {
      setError("Attachment observations could not be loaded.");
    } finally {
      setBusy(false);
    }
  }
  if (!result.id) return <p>Attachment analysis {label(result.status)}.</p>;
  return <div><button disabled={busy} type="button" aria-expanded={!!data}
    onClick={() => data ? setData(undefined) : void load()}>
    {data ? "Hide attachment findings" : "Attachment & QR Analysis"}
  </button>{error && <p role="alert">{error}</p>}
    {data && <section className="monitoring-panel" aria-label="Attachment and QR Analysis">
      <h4>Attachment &amp; QR Analysis</h4>
      <p>{label(data.status)} · {data.analyzer} · Antivirus {data.antivirus ?? "disabled"}</p>
      <p>Static findings describe the examined content. Unexamined content remains unknown.</p>
      {data.coverage_limited && <p>Some content exceeded coverage limits.</p>}
      {data.parts?.map(part => <details key={part.part}><summary>
        {part.filename} · {label(part.status)}
      </summary>
        <p>Part {part.part} · {part.inline ? "inline" : "attachment"} · {part.decoded ?? "Unknown"} bytes</p>
        <p>{part.declared} · Detected {label(part.detected)} · SHA-256 <code>{part.sha256 ?? "Unavailable"}</code></p>
        {part.qr_status && <p>QR {label(part.qr_status)} · {part.qr?.map(label).join(", ")}</p>}
        {part.ocr_status && <p>OCR {label(part.ocr_status)} · {part.ocr_words ?? 0} words
          {part.ocr_confidence !== undefined && " · Mean OCR confidence " + part.ocr_confidence}</p>}
        {part.pages !== undefined && <p>PDF pages attempted {part.pages} of {part.pages_total}</p>}
        {part.rules.length > 0 && <p>Advisory observations · {part.rules.map(label).join(", ")}</p>}
      </details>)}
      {!data.parts?.length && <p>No attachment inventory available for this result.</p>}
      {!!data.urls?.length && <ul>{data.urls.map((url, index) => <li key={index}>
        Part {url.part}{url.page ? " · Page " + url.page : ""} · {label(url.method)} ·
        {" "}{url.host?.replaceAll(".", "[.]") ?? label(url.status)}
      </li>)}</ul>}
    </section>}
  </div>;
}
