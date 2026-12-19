import { useCallback, useEffect, useState } from "react";
import Mailboxes from "./Mailboxes";
import { getReadiness, getVersion, type ReadinessResponse, type VersionResponse } from "./api";

const projectTitle = "AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform";

export default function App() {
  const [version, setVersion] = useState<VersionResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checkedAt, setCheckedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [versionResponse, readinessResponse] = await Promise.all([getVersion(), getReadiness()]);
      setVersion(versionResponse);
      setReadiness(readinessResponse);
      setCheckedAt(new Date().toISOString());
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to reach the backend.");
      setReadiness(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const initialCheck = window.setTimeout(() => void refresh(), 0);
    const interval = window.setInterval(() => void refresh(), 15000);
    return () => {
      window.clearTimeout(initialCheck);
      window.clearInterval(interval);
    };
  }, [refresh]);

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark" aria-hidden="true">ET</div>
        <div>
          <p className="eyebrow">Local development environment</p>
          <h1>{projectTitle}</h1>
        </div>
        <span className="phase-pill">Local development</span>
      </header>

      <section className="intro" aria-labelledby="status-heading">
        <div>
          <p className="eyebrow">Platform foundation</p>
          <h2 id="status-heading">Service status</h2>
          <p className="muted">Live status from the authenticated backend API. No email or detection data is shown.</p>
        </div>
        <button type="button" onClick={() => void refresh()} disabled={loading}>
          {loading ? "Checking…" : "Refresh status"}
        </button>
      </section>

      {error && <div className="error-banner" role="alert">Backend check failed: {error}</div>}

      <section className="status-grid" aria-label="Application and dependency status">
        <StatusCard title="Backend API" state={loading ? "checking" : error ? "unavailable" : "available"} />
        <StatusCard title="PostgreSQL" state={readiness?.dependencies.postgresql ?? "unknown"} />
        <StatusCard title="Redis" state={readiness?.dependencies.redis ?? "unknown"} />
      </section>

      <section className="details-panel" aria-label="Build details">
        <div><span>Application version</span><strong>{version?.version ?? "Unavailable"}</strong></div>
        <div><span>Last successful health check</span><strong>{checkedAt ? new Date(checkedAt).toLocaleString() : "Not checked"}</strong></div>
        <div><span>Readiness</span><strong>{readiness?.status ?? "Unknown"}</strong></div>
      </section>

      <Mailboxes />
      <footer>Local development · Mailbox acquisition is manual and read-only.</footer>
    </main>
  );
}

function StatusCard({ title, state }: { title: string; state: string }) {
  const available = state === "available";
  const pending = state === "checking";
  return (
    <article className="status-card">
      <div className={`status-dot ${available ? "ok" : pending ? "pending" : "down"}`} aria-hidden="true" />
      <div>
        <h3>{title}</h3>
        <p className="status-value">{pending ? "Checking" : state === "unknown" ? "Unknown" : available ? "Available" : "Unavailable"}</p>
      </div>
    </article>
  );
}
