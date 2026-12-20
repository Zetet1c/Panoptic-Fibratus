import { useEffect, useRef, useState } from "react";
import {
  ArrowUpRight,
  CircleHelp,
  Copy,
  ExternalLink,
  GitBranch,
  Pause,
  Play,
  RefreshCw,
  Search,
  Radio,
} from "lucide-react";
import {
  api,
  Badge,
  Empty,
  Header,
  Loading,
  Modal,
  when,
  type PageProps,
} from "./ui";
import "./live.css";

type Activity = {
  id: number;
  endpoint_id: number;
  hostname: string;
  received: string;
  timestamp: string;
  category: string;
  name: string;
  severity: string;
  process: string;
  pid: number | null;
  parent: string;
  ppid: number | null;
  username: string;
  technique: string;
};
type Tail = {
  items: Activity[];
  next_cursor: number;
  more: boolean;
  reset: boolean;
  scan_window: number;
  checked: string;
  source: {
    hostname: string;
    mode: string;
    last_seen: string | null;
    last_failure: string | null;
  } | null;
  destinations: string[];
};
type Inventory = { items: { id: number; hostname: string }[]; total: number };
type Context = Pick<
  Activity,
  "timestamp" | "hostname" | "process" | "pid" | "technique"
> & {
  event_id: number;
  product: string;
  url: string;
};
const categories = [
  "alert",
  "process",
  "network",
  "file",
  "registry",
  "memory",
  "module",
  "thread",
  "handle",
  "driver",
  "object",
  "threadpool",
  "other",
  "unknown",
];
const capacity = 300;

function Handoff({
  activity,
  products,
}: {
  activity: Activity;
  products: string[];
}) {
  const [context, setContext] = useState<Context>();
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  if (!products.length) return null;
  async function prepare(product: string) {
    setBusy(true);
    setContext(undefined);
    setStatus("");
    try {
      setContext(
        await api<Context>("/live/handoff", "POST", {
          event_id: activity.id,
          product,
        }),
      );
    } catch (e) {
      setStatus((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const summary = context
    ? JSON.stringify(
        {
          panoptic_id: context.event_id,
          host: context.hostname,
          timestamp: context.timestamp,
          process: context.process,
          pid: context.pid,
          technique: context.technique,
        },
        null,
        2,
      )
    : "";
  return (
    <section className="stack live-review">
      <div>
        <h3>External investigation</h3>
        <p className="muted">
          Prepare a local, audited reference. Review the fields before copying
          them. Opening a console sends no event details.
        </p>
      </div>
      <div className="row">
        {products.map((product) => (
          <button
            key={product}
            disabled={busy}
            onClick={() => prepare(product)}
          >
            Prepare for {product}
          </button>
        ))}
      </div>
      {context && (
        <>
          <pre>{summary}</pre>
          <span className="muted">{context.url}</span>
          <div className="toolbar">
            <button
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(summary);
                  setStatus("Reference copied.");
                } catch {
                  setStatus(
                    "Clipboard unavailable. Select and copy the text above.",
                  );
                }
              }}
            >
              <Copy />
              Copy reference
            </button>
            <a
              href={context.url}
              rel="noopener noreferrer"
              target="_blank"
              className="row"
            >
              Open {context.product} <ExternalLink />
            </a>
          </div>
        </>
      )}
      {status && <div role="status">{status}</div>}
    </section>
  );
}

export default function Live({ params, go, demo, user }: PageProps) {
  const endpoint = params.get("endpoint") || "";
  const category = params.get("category") || "";
  const process = params.get("process") || "";
  const [hosts, setHosts] = useState<Inventory>();
  const [hostError, setHostError] = useState("");
  const [paused, setPaused] = useState(false);
  const [selected, setSelected] = useState<Activity>();
  const [rows, setRows] = useState<Activity[]>([]);
  const [batch, setBatch] = useState<Tail>();
  const [error, setError] = useState("");
  const [reset, setReset] = useState(false);
  const [retry, setRetry] = useState(0);
  const [hidden, setHidden] = useState(document.hidden);
  const cursor = useRef<number | undefined>(undefined);
  const stopped = paused || hidden || !!selected;
  const filter = (changes: Record<string, string>) =>
    go(
      "live",
      Object.fromEntries(
        Object.entries({ endpoint, category, process, ...changes }).filter(
          ([, v]) => v,
        ),
      ),
    );

  useEffect(() => {
    let active = true;
    api<Inventory>("/endpoints?limit=500&sort=hostname&order=asc")
      .then((r) => {
        if (active) setHosts(r);
      })
      .catch((e) => {
        if (active) setHostError(e.message);
      });
    function visibility() {
      setHidden(document.hidden);
    }
    document.addEventListener("visibilitychange", visibility);
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [retry]);

  useEffect(() => {
    cursor.current = undefined;
    setRows([]);
    setBatch(undefined);
    setReset(false);
    setPaused(false);
    setSelected(undefined);
    setError("");
  }, [endpoint, category, process]);

  useEffect(() => {
    if (stopped) return;
    let active = true;
    let timer: number;
    async function poll() {
      const query = new URLSearchParams();
      if (endpoint) query.set("endpoint_id", endpoint);
      if (category) query.set("category", category);
      if (process) query.set("process", process);
      if (cursor.current !== undefined)
        query.set("cursor", String(cursor.current));
      try {
        const tail = await api<Tail>("/live?" + query);
        if (!active) return;
        cursor.current = tail.next_cursor;
        if (tail.reset) setReset(true);
        if (tail.items.length || tail.reset) {
          const latest = tail.items.slice().reverse();
          setRows((previous) =>
            tail.reset ? latest : [...latest, ...previous].slice(0, capacity),
          );
        }
        setBatch(tail);
        setError("");
        timer = window.setTimeout(poll, tail.more ? 500 : 3000);
      } catch (e) {
        if (!active) return;
        setError((e as Error).message);
        timer = window.setTimeout(poll, 10000);
      }
    }
    void poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [stopped, retry, endpoint, category, process]);

  const source = batch?.source;
  const state = stopped
    ? "Paused"
    : error
      ? "Retrying"
      : !batch
        ? "Connecting"
        : batch.more
          ? "Catching up"
          : "Following";
  const id = String(selected?.endpoint_id);
  return (
    <>
      <Header
        title="Live investigation"
        subtitle="Follow incoming detections and events in receipt order. Select a record to pause and inspect it."
      >
        <a
          className="row live-guide"
          href="/guide/LIVE_INVESTIGATION.md"
          target="_blank"
          rel="noreferrer"
        >
          <CircleHelp />
          Guide
        </a>
        <button onClick={() => setPaused(!paused)}>
          {paused ? (
            <>
              <Play />
              Resume
            </>
          ) : (
            <>
              <Pause />
              Pause
            </>
          )}
        </button>
        <button
          className="icon"
          disabled={stopped}
          aria-label="Refresh activity"
          title="Refresh activity"
          onClick={() => {
            setHostError("");
            setRetry((n) => n + 1);
          }}
        >
          <RefreshCw />
        </button>
      </Header>
      <div className="stack">
        {demo && (
          <div className="small">
            Demo uses stored synthetic activity. Live ingestion is disabled.
          </div>
        )}
        <section className="panel">
          <div className="toolbar live-tools">
            <form
              className="row"
              onSubmit={(e) => {
                e.preventDefault();
                filter({
                  process: String(
                    new FormData(e.currentTarget).get("process") || "",
                  ).trim(),
                });
              }}
            >
              <select
                aria-label="Endpoint"
                value={endpoint}
                onChange={(e) => filter({ endpoint: e.target.value })}
              >
                <option value="">All endpoints</option>
                {endpoint &&
                  !hosts?.items.some(
                    (item) => String(item.id) === endpoint,
                  ) && (
                    <option value={endpoint}>
                      {source?.hostname || "Endpoint #" + endpoint}
                    </option>
                  )}
                {hosts?.items.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.hostname}
                  </option>
                ))}
              </select>
              <select
                aria-label="Category"
                value={category}
                onChange={(e) => filter({ category: e.target.value })}
              >
                <option value="">All activity</option>
                {categories.map((c) => (
                  <option value={c} key={c}>
                    {c === "alert"
                      ? "Detections"
                      : c[0].toUpperCase() + c.slice(1)}
                  </option>
                ))}
              </select>
              <div className="live-search">
                <input
                  key={process}
                  defaultValue={process}
                  name="process"
                  type="search"
                  aria-label="Exact process name"
                  placeholder="Exact process name"
                  maxLength={512}
                />
                <button
                  className="icon ghost"
                  aria-label="Apply process filter"
                >
                  <Search />
                </button>
              </div>
              {(endpoint || category || process) && (
                <button
                  type="button"
                  className="ghost"
                  onClick={() => go("live")}
                >
                  Clear filters
                </button>
              )}
            </form>
            <div className="row live-state" data-state={state} role="status">
              <Radio />
              {state}
            </div>
          </div>
          {hostError && (
            <p className="error live-strip">
              Endpoint list unavailable. {hostError}
            </p>
          )}
          {hosts && hosts.total > hosts.items.length && (
            <p className="small live-strip">
              Showing the first 500 endpoint choices. Open other hosts through{" "}
              <a href="#endpoints">All endpoints</a>.
            </p>
          )}
          {source && (
            <div className="toolbar live-source live-strip">
              <div className="row">
                <a href={"#endpoints?id=" + endpoint}>{source.hostname}</a>
                <span>
                  {source.mode === "raw" ? "Raw telemetry" : "Detections only"}
                </span>
                <span>Last accepted batch · {when(source.last_seen)}</span>
                {source.last_failure && (
                  <span>Last rejection · {when(source.last_failure)}</span>
                )}
              </div>
              <a href={"#deployments?id=" + endpoint}>Deployment status ↗</a>
            </div>
          )}
          {reset && (
            <div role="status" className="live-strip">
              Server cursor moved backwards. The view restarted at the latest
              activity.
            </div>
          )}
          {error && (
            <div role="alert" className="error live-strip">
              {error}. Displayed activity may be stale.
            </div>
          )}
          <div className="toolbar live-strip small">
            <span>{rows.length} retained here · newest first</span>
            <span>Last check · {when(batch?.checked)}</span>
          </div>
          {!batch && !error && !stopped ? (
            <Loading />
          ) : !rows.length ? (
            <Empty>
              {error
                ? "Waiting for a successful read."
                : stopped
                  ? "Updates paused."
                  : "No matching activity in the recent window. A quiet feed cannot verify sensor health."}
            </Empty>
          ) : (
            <div className="table-wrap live-table">
              <table>
                <thead>
                  <tr>
                    <th>Received</th>
                    <th>Activity</th>
                    <th>Name</th>
                    <th>Endpoint</th>
                    <th>Process</th>
                    <th>PID</th>
                    <th>User</th>
                    <th>Technique</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((item) => (
                    <tr
                      className="clickable"
                      key={item.id}
                      onClick={() => setSelected(item)}
                    >
                      <td className="muted" title={item.received}>
                        {when(item.received)}
                      </td>
                      <td>
                        {item.category === "alert" ? (
                          <Badge value={item.severity} />
                        ) : (
                          item.category
                        )}
                      </td>
                      <td>
                        <button
                          className="live-link live-name"
                          title={item.name}
                        >
                          {item.name}
                        </button>
                      </td>
                      <td>
                        <button
                          className="live-link"
                          title={"Filter by " + item.hostname}
                          onClick={(e) => {
                            e.stopPropagation();
                            filter({ endpoint: String(item.endpoint_id) });
                          }}
                        >
                          {item.hostname}
                        </button>
                      </td>
                      <td>
                        {item.process ? (
                          <button
                            className="live-link"
                            title={"Filter by " + item.process}
                            onClick={(e) => {
                              e.stopPropagation();
                              filter({ process: item.process });
                            }}
                          >
                            {item.process}
                          </button>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="mono">{item.pid ?? "—"}</td>
                      <td title={item.username}>{item.username || "—"}</td>
                      <td className="mono">{item.technique || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="live-strip small">
            Checks every 3 seconds. Starts with up to 100 matches in the latest{" "}
            {(batch?.scan_window ?? 5000).toLocaleString()} IDs and keeps{" "}
            {capacity} rows in this tab. Use <a href="#workspace">Workspace</a>{" "}
            for older evidence.
          </p>
        </section>
      </div>
      {selected && (
        <Modal
          title={selected.name}
          onClose={() => setSelected(undefined)}
          width={650}
        >
          <div className="stack">
            <div className="row">
              <Badge
                value={
                  selected.category === "alert"
                    ? selected.severity
                    : selected.category
                }
              />
              <span className="muted">Record #{selected.id} · Feed paused</span>
            </div>
            <dl className="live-fields">
              {Object.entries({
                Endpoint: selected.hostname,
                User: selected.username,
                "Event time (UTC)": selected.timestamp,
                "Received (UTC)": selected.received,
                Process: selected.process,
                PID: selected.pid,
                Parent: selected.parent,
                "Parent PID": selected.ppid,
                Technique: selected.technique,
              }).map(([name, value]) => (
                <div key={name}>
                  <dt>{name}</dt>
                  <dd>{value == null || value === "" ? "—" : value}</dd>
                </div>
              ))}
            </dl>
            <div className="row">
              <button
                className="primary"
                onClick={() =>
                  go(selected.category === "alert" ? "alerts" : "events", {
                    id: String(selected.id),
                  })
                }
              >
                Inspect evidence <ArrowUpRight />
              </button>
              <button
                onClick={() => go("workspace", { endpoint: id, view: "tree" })}
              >
                <GitBranch />
                Process tree
              </button>
              {["admin", "analyst"].includes(user.role) && (
                <button
                  onClick={() =>
                    go("investigations", {
                      endpoint: id,
                      event: String(selected.id),
                    })
                  }
                >
                  Start session
                </button>
              )}
              <button onClick={() => go("endpoints", { id })}>
                Endpoint details
              </button>
            </div>
            <Handoff activity={selected} products={batch?.destinations ?? []} />
          </div>
        </Modal>
      )}
    </>
  );
}
