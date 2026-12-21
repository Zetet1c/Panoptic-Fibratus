import { useState, useEffect, type ReactNode } from "react";
import { api } from "./ui";

export function useQuery<T>(path: string, refresh = 0) {
  const [result, setResult] = useState<{
    path: string;
    data?: T;
    error?: string;
  }>();
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!path) return;
    let current = true;
    setResult(undefined);
    api<T>(path)
      .then((data) => {
        if (current) setResult({ path, data });
      })
      .catch((e: Error) => {
        if (current) setResult({ path, error: e.message });
      });
    return () => {
      current = false;
    };
  }, [path, refresh, retry]);
  const data = path === result?.path ? result.data : undefined;
  const fallback =
    result?.error && path === result.path ? (
      <div className="error row" role="alert">
        {result.error}{" "}
        <button onClick={() => setRetry((n) => n + 1)}>Retry</button>
      </div>
    ) : (
      <div className="inv-loading" role="status">
        Loading records…
      </div>
    );
  return { data, fallback };
}

export function Fields({ values }: { values: Record<string, ReactNode> }) {
  return (
    <dl className="inv-fields">
      {Object.entries(values).map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>
            {value === "" || value == null ? (
              <span className="muted">Unknown</span>
            ) : (
              value
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export type Endpoint = {
  id: number;
  hostname: string;
  group_id: number | null;
  group_name: string;
  policy_id: number | null;
  policy_name: string;
  mode: string;
  created: string;
  first_seen: string;
  last_seen: string;
  last_alert: string;
  last_event: string;
  checked: string | null;
  service: string | null;
  managed: boolean | null;
  setup: string | null;
  health: string;
  reason: string;
  activity: string;
  alerts: number;
  events: number;
  notes: string;
  tags: string[];
  ip: string;
  version: string;
  os: string;
};
