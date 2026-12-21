export const formatStatus = (value: string) => value.toLowerCase().replaceAll("_", " ");

export interface VersionResponse {
  project: string;
  version: string;
}

export interface ReadinessResponse {
  status: "ready" | "not_ready";
  dependencies: {
    postgresql: "available" | "unavailable";
    redis: "available" | "unavailable";
  };
  request_id: string;
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  if (!response.ok) {
    throw new Error(`Backend returned HTTP ${response.status}`);
  }
  return (await response.json()) as T;
}

export const getVersion = () => getJson<VersionResponse>("/api/v1/version");
export async function getReadiness(): Promise<ReadinessResponse> {
  const response = await fetch("/api/v1/health/ready", { headers: { Accept: "application/json" } });
  const result = (await response.json()) as ReadinessResponse;
  if (!response.ok && response.status !== 503) {
    throw new Error(`Backend returned HTTP ${response.status}`);
  }
  return result;
}
