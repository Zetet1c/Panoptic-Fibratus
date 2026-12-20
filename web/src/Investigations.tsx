import { useEffect, useState } from "react";
import {
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  Clock3,
  Download,
  File,
  Globe,
  History,
  List,
  Monitor,
  Network,
  Pin,
  PinOff,
  Plus,
  RefreshCw,
  ShieldAlert,
  Square,
  StickyNote,
} from "lucide-react";
import {
  api,
  Badge,
  download,
  Empty,
  Header,
  Loading,
  Modal,
  when,
  type PageProps,
} from "./ui";
import "./session-review.css";

type Host = { id: number; hostname: string };
type Summary = {
  id: number;
  endpoint_id: number;
  hostname: string;
  owner: string;
  reason: string;
  started: string;
  expires: string;
  closed: string | null;
  state: "active" | "closed" | "expired";
  pin_count: number;
};
type Evidence = {
  id: number;
  name: string;
  category: string;
  severity: string;
  process: string;
  pid: number | null;
  received: string;
  timestamp: string;
  pinned_at?: string;
  parent: string;
  ppid: number | null;
  username: string;
  technique: string;
};
type Entry = {
  id: number;
  timestamp: string;
  actor: string;
  action: string;
  detail: string;
};
type Detail = Summary & {
  checked: string;
  pins: Evidence[];
  history: Entry[];
  host: {
    mode: string;
    version: string;
    last_seen: string | null;
    last_failure: string | null;
    heartbeat: string | null;
  };
};
type Results = {
  items: Evidence[];
  more: boolean;
  checked: string;
  history: Entry[];
};
const base = "/investigations";
const guide = (
  <a
    href="/guide/INVESTIGATIONS.md"
    target="_blank"
    rel="noreferrer"
    className="row"
  >
    <CircleHelp />
    Guide
  </a>
);

function Start({
  params,
  go,
  close,
}: Pick<PageProps, "params" | "go"> & { close: () => void }) {
  const preset = params.get("endpoint") || "";
  const event = params.get("event");
  const [endpoint, setEndpoint] = useState(preset);
  const [inventory, setInventory] = useState<{
    items: Host[];
    total: number;
  }>();
  const [minutes, setMinutes] = useState("30");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    let current = true;
    const load = preset
      ? api<Host>("/endpoints/" + encodeURIComponent(preset)).then((host) => ({
          items: [host],
          total: 1,
        }))
      : api<{ items: Host[]; total: number }>(
          "/endpoints?limit=500&sort=hostname&order=asc",
        );
    load
      .then((data) => {
        if (current) setInventory(data);
      })
      .catch((e) => {
        if (current) setError(e.message);
      });
    return () => {
      current = false;
    };
  }, [preset]);
  return (
    <Modal
      title="Start investigation"
      onClose={() => {
        if (!busy) close();
      }}
    >
      <form
        className="stack"
        onSubmit={async (e) => {
          e.preventDefault();
          if (busy) return;
          setBusy(true);
          setError("");
          try {
            const item = await api<Detail>(base, "POST", {
              endpoint_id: Number(endpoint),
              reason: reason.trim(),
              minutes: Number(minutes),
              event_id: event ? Number(event) : null,
            });
            go("investigations", { id: String(item.id) });
          } catch (err) {
            setError((err as Error).message);
            setBusy(false);
          }
        }}
      >
        <p className="muted">
          Review records received by Panoptic for one host. This session runs on
          the server and sends nothing to Windows.
        </p>
        <label>
          Endpoint
          <select
            required
            value={endpoint}
            disabled={!!preset || busy}
            onChange={(e) => setEndpoint(e.target.value)}
          >
            <option value="">
              {inventory ? "Choose an endpoint" : "Loading endpoints…"}
            </option>
            {inventory?.items.map((h) => (
              <option key={h.id} value={h.id}>
                {h.hostname}
              </option>
            ))}
          </select>
        </label>
        {inventory && inventory.total > inventory.items.length && (
          <p className="small">
            Showing the first 500 hosts. Start from{" "}
            <a href="#endpoints">All endpoints</a> to select another host.
          </p>
        )}
        {inventory?.total === 0 && (
          <p>
            <a href="#endpoints">Enroll an endpoint</a> before starting a
            session.
          </p>
        )}
        {event && (
          <p className="row">
            <Pin />
            Record #{event} will be pinned when the session starts.
          </p>
        )}
        <label>
          Reason
          <textarea
            required
            minLength={3}
            maxLength={240}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="What are you investigating?"
          />
        </label>
        <label>
          Duration
          <select value={minutes} onChange={(e) => setMinutes(e.target.value)}>
            {[15, 30, 60].map((n) => (
              <option key={n} value={n}>
                {n} minutes
              </option>
            ))}
          </select>
        </label>
        <p className="small">
          Queries and edits are logged. Administrators can review your session.
          Keep sensitive values out of notes.
        </p>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <div className="actions">
          <button type="button" disabled={busy} onClick={close}>
            Cancel
          </button>
          <button
            className="primary"
            disabled={
              busy || !endpoint || !inventory || reason.trim().length < 3
            }
          >
            Start session
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Sessions({ params, user, go }: PageProps) {
  const [start, setStart] = useState(params.has("endpoint"));
  const [state, filter] = useState("");
  const [offset, page] = useState(0);
  const [refresh, reload] = useState(0);
  const [data, setData] = useState<{
    items: Summary[];
    total: number;
    checked: string;
  }>();
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    setError("");
    setData(undefined);
    api(
      base +
        "?offset=" +
        offset +
        "&limit=25" +
        (state ? "&state=" + state : ""),
    )
      .then((data) => {
        if (active) setData(data);
      })
      .catch((e) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [offset, state, refresh]);
  return (
    <>
      <Header
        title="Investigation sessions"
        subtitle="Review one endpoint at a time, pin relevant evidence and record your findings."
      >
        {guide}
        <button
          aria-label="Refresh sessions"
          onClick={() => reload(refresh + 1)}
        >
          <RefreshCw />
        </button>
        <button className="primary" onClick={() => setStart(true)}>
          <Plus />
          New session
        </button>
      </Header>
      <div className="panel">
        <div className="toolbar pad">
          <div>
            <h2>{user.role === "admin" ? "All sessions" : "Your sessions"}</h2>
            {data && (
              <p className="small">
                {data.total} found · Updated {when(data.checked)}
              </p>
            )}
          </div>
          <select
            aria-label="Session status"
            value={state}
            onChange={(e) => {
              filter(e.target.value);
              page(0);
            }}
          >
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="closed">Closed</option>
            <option value="expired">Expired</option>
          </select>
        </div>
        {error ? (
          <p role="alert" className="pad error">
            {error}
          </p>
        ) : !data ? (
          <Loading />
        ) : !data.items.length ? (
          <Empty>
            {state || offset
              ? "No sessions on this page."
              : "Start a session to review retained evidence and build an investigation history."}
          </Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Session</th>
                  <th>State</th>
                  <th>Reason</th>
                  <th>Owner</th>
                  <th>Pins</th>
                  <th>Started</th>
                  <th>Ends</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((s) => (
                  <tr
                    className="clickable"
                    key={s.id}
                    onClick={() => go("investigations", { id: String(s.id) })}
                  >
                    <td>
                      <a
                        href={"#investigations?id=" + s.id}
                        onClick={(e) => e.stopPropagation()}
                      >
                        #{s.id} · {s.hostname}
                      </a>
                    </td>
                    <td>
                      <Badge value={s.state} />
                    </td>
                    <td className="session-reason">{s.reason}</td>
                    <td>{s.owner}</td>
                    <td>{s.pin_count}</td>
                    <td>{when(s.started)}</td>
                    <td>{when(s.closed || s.expires)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data && (offset > 0 || data.total > 25) && (
          <div className="actions pad">
            <button disabled={!offset} onClick={() => page(offset - 25)}>
              <ChevronLeft />
              Previous
            </button>
            Page {offset / 25 + 1}
            <button
              disabled={offset + 25 >= data.total}
              onClick={() => page(offset + 25)}
            >
              Next
              <ChevronRight />
            </button>
          </div>
        )}
      </div>
      {start && (
        <Start
          params={params}
          go={go}
          close={() =>
            params.has("endpoint") ? go("investigations") : setStart(false)
          }
        />
      )}
    </>
  );
}

const views = [
  ["recent", "Recent", List],
  ["alerts", "Alerts", ShieldAlert],
  ["process", "Processes", Monitor],
  ["network", "Network", Globe],
  ["file", "Files", File],
  ["registry", "Registry", Network],
] as const;
const windows = {
  15: "15 minutes",
  60: "1 hour",
  1440: "24 hours",
  10080: "7 days",
};
const historyLabel: Record<string, string> = {
  start: "Started",
  query: "Query",
  pin: "Pinned",
  unpin: "Unpinned",
  note: "Note",
  close: "Closed",
};

function EvidenceLink({ row }: { row: Evidence }) {
  return (
    <a
      href={`#${row.category === "alert" ? "alerts" : "events"}?id=${row.id}`}
      title={"Inspect record #" + row.id}
    >
      {row.name || "Record #" + row.id}
    </a>
  );
}

function Session({ id, user }: { id: string; user: PageProps["user"] }) {
  const path = base + "/" + encodeURIComponent(id);
  const [session, setSession] = useState<Detail>();
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [minutes, lookback] = useState<keyof typeof windows>(1440);
  const [process, setProcess] = useState("");
  const [result, setResult] = useState<
    Results & { title: string; view: string }
  >();
  const [remaining, tick] = useState(0);
  const [clock, sync] = useState({ expires: 0, checked: 0, asOf: 0 });

  function update(data: Detail) {
    setSession(data);
    const expires = Date.parse(data.expires),
      checked = Date.parse(data.checked);
    sync({ expires, checked, asOf: Date.now() });
    tick(Math.ceil((expires - checked) / 1000));
  }
  useEffect(() => {
    let active = true;
    api<Detail>(path)
      .then((data) => {
        if (active) update(data);
      })
      .catch((e) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [path]);
  useEffect(() => {
    if (!clock.expires || session?.state !== "active") return;
    const interval = window.setInterval(() => {
      const left = clock.expires - clock.checked - (Date.now() - clock.asOf);
      tick(Math.ceil(left / 1000));
      if (left <= 0) clearInterval(interval);
    }, 1000);
    return () => clearInterval(interval);
  }, [clock, session?.state]);

  const state =
    session?.state === "active" && remaining <= 0 ? "expired" : session?.state;
  const active = state === "active";
  const editable = active && session?.owner === user.username;
  const time =
    Math.floor(remaining / 60) + ":" + String(remaining % 60).padStart(2, "0");
  async function action(kind = "", body?: unknown) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      const next = await api<Detail>(
        path + (kind ? "/" + kind : ""),
        kind ? "POST" : "GET",
        body,
      );
      update(next);
      if (kind === "notes") setNote("");
      if (kind === "close") {
        setResult(undefined);
        setConfirm(false);
      }
      if (kind === "export")
        download(
          "panoptic-investigation-" + id + ".json",
          JSON.stringify(next, null, 2),
        );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function query(view: string, label: string) {
    if (busy || !editable) return;
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      const data = await api<Results>(path + "/query", "POST", {
        view,
        minutes,
        process: process.trim(),
      });
      setResult({
        ...data,
        view,
        title: [label, windows[minutes], process.trim()]
          .filter(Boolean)
          .join(" · "),
      });
      setSession(
        (previous) => previous && { ...previous, history: data.history },
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  function pin(row: Evidence, pinned: boolean) {
    const text = (pinned ? "Unpin" : "Pin") + " record #" + row.id;
    return (
      <button
        className="icon ghost"
        title={text}
        aria-label={text}
        disabled={busy}
        onClick={() => action("pins", { event_id: row.id, pinned: !pinned })}
      >
        {pinned ? <PinOff /> : <Pin />}
      </button>
    );
  }
  const back = (
    <a href="#investigations" className="row">
      <ArrowLeft />
      Sessions
    </a>
  );
  if (!session)
    return (
      <div className="stack">
        {back}
        {error ? (
          <div className="row">
            <p role="alert" className="error">
              {error}
            </p>
            <button onClick={() => action()} disabled={busy}>
              Retry
            </button>
          </div>
        ) : (
          <Loading />
        )}
      </div>
    );
  const { host, hostname, endpoint_id } = session;
  return (
    <div className="session-page">
      <div className="toolbar session-crumb">
        {back}
        {guide}
      </div>
      <Header
        title={hostname}
        subtitle={
          "Session #" +
          session.id +
          " · " +
          session.owner +
          " · Started " +
          when(session.started)
        }
      >
        <button disabled={busy} onClick={() => action()}>
          <RefreshCw />
          Refresh
        </button>
        <button disabled={busy} onClick={() => action("export")}>
          <Download />
          Export JSON
        </button>
        {active && (
          <button
            className="danger"
            disabled={busy}
            onClick={() => {
              setError("");
              setConfirm(true);
            }}
          >
            <Square />
            End session
          </button>
        )}
      </Header>
      <div className="stack">
        <section className="panel pad stack session-summary">
          <div className="toolbar">
            <div className="row">
              <Badge value={state!} />
              <strong>{session.reason}</strong>
            </div>
            <div className="row small">
              <Clock3 />
              {active ? (
                <span>
                  <b>{time}</b> left · Expires {when(session.expires)}
                </span>
              ) : (
                when(session.closed || session.expires)
              )}
            </div>
          </div>
          <div className="session-stats">
            <div>
              <span>Collection</span>
              <a href={"#endpoints?id=" + endpoint_id}>
                {host.mode === "detections" ? "Detections" : "Raw telemetry"} ·{" "}
                {host.version || "Version unknown"}
              </a>
            </div>
            <div>
              <span>Last receipt</span>
              {when(host.last_seen)}
            </div>
            <div>
              <span>Last rejection</span>
              {when(host.last_failure)}
            </div>
            <div>
              <span>Management heartbeat</span>
              <a href={"#deployments?id=" + endpoint_id}>
                {host.heartbeat ? when(host.heartbeat) : "No report"}
              </a>
            </div>
          </div>
        </section>
        {error && !confirm && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        {!editable && (
          <p className="muted">
            {active
              ? "Only the session owner can run queries and edit evidence."
              : "This session has ended. Pinned evidence and history are available for review."}
          </p>
        )}
        <div className="session-layout">
          <div className="stack">
            {editable && (
              <section className="panel">
                <div className="stack pad">
                  <div>
                    <h2>Search activity</h2>
                    <p className="small">
                      Choose a view to query retained records by receipt time.
                      Each query is logged.
                    </p>
                  </div>
                  <div className="session-filters">
                    <label>
                      Lookback
                      <select
                        value={minutes}
                        onChange={(e) =>
                          lookback(
                            Number(e.target.value) as keyof typeof windows,
                          )
                        }
                      >
                        {Object.entries(windows).map(([value, label]) => (
                          <option key={value} value={value}>
                            {label}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Exact process name
                      <input
                        value={process}
                        maxLength={512}
                        placeholder="All processes"
                        onChange={(e) => setProcess(e.target.value)}
                      />
                    </label>
                  </div>
                  <div className="session-views">
                    {views.map(([view, label, Icon]) => (
                      <button
                        key={view}
                        disabled={busy}
                        aria-pressed={result?.view === view}
                        onClick={() => query(view, label)}
                      >
                        <Icon />
                        {label}
                      </button>
                    ))}
                  </div>
                </div>
                {result && (
                  <>
                    <div
                      role="status"
                      className="toolbar session-results small"
                    >
                      <strong>{result.title}</strong>
                      <span>
                        {result.more
                          ? "Latest 50"
                          : result.items.length + " records"}{" "}
                        · {when(result.checked)}
                      </span>
                    </div>
                    {!result.items.length ? (
                      <Empty>
                        No matching records. Try a longer window or another
                        view.
                      </Empty>
                    ) : (
                      <div className="table-wrap session-table">
                        <table>
                          <thead>
                            <tr>
                              <th>Pin</th>
                              <th>Activity</th>
                              <th>Received</th>
                              <th>Process</th>
                              <th>Parent</th>
                              <th>User</th>
                              <th>Technique</th>
                            </tr>
                          </thead>
                          <tbody>
                            {result.items.map((r) => (
                              <tr key={r.id}>
                                <td>
                                  {session.pins.some((p) => p.id === r.id) ? (
                                    <Pin
                                      aria-label="Pinned"
                                      color="var(--accent)"
                                    />
                                  ) : (
                                    pin(r, false)
                                  )}
                                </td>
                                <td>
                                  <EvidenceLink row={r} />
                                  <small>
                                    #{r.id} · {r.category}{" "}
                                    {r.category === "alert" && (
                                      <Badge value={r.severity} />
                                    )}
                                  </small>
                                </td>
                                <td title={"Event time " + when(r.timestamp)}>
                                  {when(r.received)}
                                </td>
                                <td>
                                  {r.process || "—"}
                                  <small>
                                    {r.pid != null ? "PID " + r.pid : ""}
                                  </small>
                                </td>
                                <td>
                                  {r.parent || "—"}
                                  <small>
                                    {r.ppid != null ? "PID " + r.ppid : ""}
                                  </small>
                                </td>
                                <td>{r.username || "—"}</td>
                                <td>{r.technique || "—"}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}
              </section>
            )}
            <section className="panel pad stack">
              <div>
                <h2 className="row">
                  <Pin />
                  Pinned evidence · {session.pins.length}
                </h2>
                <p className="small">
                  Pins expire with the underlying records. Export JSON to
                  preserve a summary.
                </p>
              </div>
              {session.pins.length === 0 && (
                <p className="muted">No pinned records.</p>
              )}
              {session.pins.map((r) => (
                <div key={r.id} className="session-pin">
                  <div>
                    <EvidenceLink row={r} />
                    <p className="small">
                      #{r.id} · {r.category} · {r.process || "Unknown process"}{" "}
                      · Received {when(r.received)}
                    </p>
                  </div>
                  {editable && pin(r, true)}
                </div>
              ))}
            </section>
          </div>
          <section className="panel pad stack">
            <h2 className="row">
              <History />
              Session history
            </h2>
            {editable && (
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  void action("notes", { body: note.trim() });
                }}
              >
                <label>
                  Session note
                  <textarea
                    value={note}
                    disabled={busy}
                    maxLength={2000}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="Record your findings…"
                  />
                </label>
                <button disabled={!note.trim() || busy} className="primary">
                  <StickyNote />
                  Add note
                </button>
              </form>
            )}
            <ol className="session-history">
              {[...session.history].reverse().map((e) => (
                <li key={e.id}>
                  <div className="toolbar">
                    <strong>{historyLabel[e.action] || e.action}</strong>
                    <time className="small" dateTime={e.timestamp}>
                      {when(e.timestamp)}
                    </time>
                  </div>
                  <small className="muted">{e.actor}</small>
                  <p>{e.detail}</p>
                </li>
              ))}
            </ol>
          </section>
        </div>
      </div>
      {confirm && (
        <Modal
          title="End investigation"
          onClose={() => {
            if (!busy) setConfirm(false);
          }}
        >
          <div className="stack">
            <p>
              End session #{session.id} for {hostname}? This permanently stops
              queries and edits. Pinned evidence and history remain available
              until retention removes them.
            </p>
            {error && (
              <p role="alert" className="error">
                {error}
              </p>
            )}
            <div className="actions">
              <button disabled={busy} onClick={() => setConfirm(false)}>
                Cancel
              </button>
              <button
                className="danger"
                disabled={!active || busy}
                onClick={() => action("close")}
              >
                Confirm end
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

export default function Investigations(props: PageProps) {
  const id = props.params.get("id");
  if (!["admin", "analyst"].includes(props.user.role))
    return (
      <Empty>
        Only analysts and administrators can access investigation sessions.
      </Empty>
    );
  for (const parameter of ["id", "endpoint", "event"]) {
    const value = props.params.get(parameter);
    if (
      value !== null &&
      (!/^[1-9]\d*$/.test(value) || !Number.isSafeInteger(Number(value)))
    ) {
      return (
        <Empty>
          Invalid investigation link.{" "}
          <a href="#investigations">Return to sessions</a>
        </Empty>
      );
    }
  }
  return id ? (
    <Session key={id} id={id} user={props.user} />
  ) : (
    <Sessions key={props.params.toString()} {...props} />
  );
}
