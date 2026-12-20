import { useEffect, useState } from "react";
import {
  ArrowUpRight,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Monitor,
  Pin,
  Radio,
  RefreshCw,
  Search,
  Settings2,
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
import "./deployments.css";

const states = [
  "manual",
  "blocked",
  "pending",
  "current",
  "failed",
  "stale",
  "cleared",
] as const;
type State = (typeof states)[number];
type Deployment = {
  id: number;
  hostname: string;
  mode: string;
  group_id: number | null;
  group_name: string | null;
  enabled: boolean;
  policy_id: number | null;
  policy_name: string | null;
  latest_version: number | null;
  desired_version: number | null;
  pinned_version: number | null;
  desired_digest: string | null;
  rule_count: number;
  observed_version: number | null;
  observed_policy_id: number | null;
  observed_digest: string | null;
  heartbeat: string | null;
  version: string;
  state: State;
  reason: string;
  eligible: boolean;
  issue: string;
};
type Detail = Deployment & {
  history: { timestamp: string; state: string; detail: string }[];
  versions: number[];
};

const revision = (v: number | null) => (v ? "v" + v : "—");
function observed(r: Deployment) {
  if (!r.observed_version) return "—";
  const other = r.observed_policy_id && r.observed_policy_id !== r.policy_id;
  return (
    (other ? "Policy #" + r.observed_policy_id + " · " : "") +
    revision(r.observed_version)
  );
}

function guide() {
  return (
    <a
      className="row dp-guide"
      target="_blank"
      rel="noreferrer"
      href="/guide/DEPLOYMENTS.md"
    >
      <BookOpen />
      Setup guide
      <ArrowUpRight size={14} />
    </a>
  );
}

// Only one request per view is active. A failed refresh keeps the last
// observation visible and marks it as outdated until the next successful poll.
function useReports<T>(path: string, tick: number) {
  const [result, setResult] = useState<{ path: string; data: T; at: string }>();
  const [failure, setFailure] = useState("");
  useEffect(() => {
    let active = true;
    let timeout: number;
    async function load() {
      try {
        const data = await api<T>(path);
        if (active) {
          setResult({ path, data, at: new Date().toISOString() });
          setFailure("");
        }
      } catch (e) {
        if (active) setFailure((e as Error).message);
      } finally {
        if (active) timeout = window.setTimeout(load, 30000);
      }
    }
    void load();
    return () => {
      active = false;
      clearTimeout(timeout);
    };
  }, [path, tick]);
  return { ...(result?.path === path ? result : {}), failure };
}

function Problem({ failure, retry }: { failure: string; retry: () => void }) {
  return (
    <div className="toolbar error" role="alert">
      {failure} Reports may be outdated.<button onClick={retry}>Retry</button>
    </div>
  );
}

function Report({
  data,
  go,
  admin,
  edit,
}: {
  data: Detail;
  go: PageProps["go"];
  admin: boolean;
  edit: () => void;
}) {
  const h = data;
  return (
    <div className="stack">
      <div className="row">
        <Badge value={h.state} />
        <span>{h.reason}</span>
      </div>
      <div className="dp-grid">
        <div>
          <span>Last heartbeat</span>
          {when(h.heartbeat)}
        </div>
        <div>
          <span>Reported sensor</span>
          {h.version || "Unknown"}
        </div>
        <div>
          <span>Host group</span>
          {h.group_name || "Unassigned"}
        </div>
        <div>
          <span>Assigned policy</span>
          {h.policy_name ? (
            <a href={"#policies?id=" + h.policy_id}>{h.policy_name}</a>
          ) : (
            "Unassigned"
          )}
        </div>
        <div>
          <span>Published revision</span>
          {revision(h.latest_version)}
        </div>
        <div>
          <span>Delivery</span>
          {!h.enabled
            ? "Disabled"
            : h.pinned_version
              ? "Pinned to " + revision(h.pinned_version)
              : "Follow latest"}
        </div>
      </div>
      <div className="panel dp-digests">
        <div>
          <div className="toolbar">
            <h3>Desired revision</h3>
            <strong>
              {h.desired_version
                ? revision(h.desired_version) + " · " + h.rule_count + " rules"
                : "—"}
            </strong>
          </div>
          <code>{h.desired_digest || "No active target digest"}</code>
        </div>
        <div>
          <div className="toolbar">
            <h3>Last reported revision</h3>
            <strong>{observed(h)}</strong>
          </div>
          <code>{h.observed_digest || "No reported digest"}</code>
        </div>
      </div>
      {h.issue && <p className="dp-caution">Latest revision · {h.issue}</p>}
      <div className="toolbar">
        <div className="row">
          <button onClick={() => go("endpoints", { id: String(h.id) })}>
            <Monitor />
            Endpoint
          </button>
          <button onClick={() => go("live", { endpoint: String(h.id) })}>
            <Radio />
            Live activity
          </button>
        </div>
        {admin && h.mode === "detections" && (
          <button className="primary" onClick={edit}>
            <Settings2 />
            Configure delivery
          </button>
        )}
      </div>
      <div>
        <h3 className="row">
          <Clock3 />
          Deployment history
        </h3>
        {!h.history.length ? (
          <p className="muted">No deployment history yet.</p>
        ) : (
          <ol className="dp-history">
            {h.history.map((e, i) => (
              <li key={i}>
                <time dateTime={e.timestamp} title={e.timestamp}>
                  {when(e.timestamp)}
                </time>
                <span>
                  <Badge value={e.state} />
                </span>
                <span>{e.detail}</span>
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}

type Decision = "latest" | "pin" | "clear";

function Change({
  targets,
  versions,
  back,
  saved,
  demo,
}: {
  targets: Deployment[];
  versions: number[];
  back: () => void;
  saved: (count: number) => void;
  demo: boolean;
}) {
  const [action, choose] = useState<Decision>("latest");
  const [version, setVersion] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const canPin =
    versions.length > 0 &&
    targets.every(
      (h) => h.mode === "detections" && h.policy_id === targets[0].policy_id,
    );
  const issues = targets.filter((h) => !h.eligible);
  const clearable = targets.every((h) => h.enabled);
  const blocked =
    action === "latest"
      ? issues.length > 0
      : action === "pin"
        ? !canPin || !version
        : !clearable;
  const next = action === "pin" ? Number(version) : null;
  const submit = async () => {
    if (blocked || saving) return;
    setError("");
    setSaving(true);
    try {
      await api("/deployments", "POST", {
        ids: targets.map((t) => t.id),
        enabled: action !== "clear",
        pinned_version: next,
      });
      saved(targets.length);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };
  return (
    <div className="stack">
      <div>
        <h3>
          {targets.length === 1
            ? targets[0].hostname
            : targets.length + " endpoints"}
        </h3>
        <p className="muted">
          {demo
            ? "Demo only. These changes stay in the synthetic database."
            : "Requires the optional Fibratus build with panoptic.enabled beside the config. Stock sensors cannot apply these settings."}
        </p>
      </div>
      <label>
        Delivery preference
        <select
          disabled={saving}
          value={action}
          onChange={(e) => {
            choose(e.target.value as Decision);
            setError("");
          }}
        >
          <option value="latest">Follow latest published revision</option>
          <option value="pin" disabled={!canPin}>
            Pin or roll back to a published revision
          </option>
          <option value="clear" disabled={!clearable}>
            Disable delivery and clear managed rules
          </option>
        </select>
      </label>
      {action === "pin" && (
        <label>
          Published revision
          <select
            value={version}
            disabled={saving}
            onChange={(e) => {
              setVersion(e.target.value);
              setError("");
            }}
          >
            <option value="">Choose a revision</option>
            {versions.map((v) => (
              <option key={v} value={v}>
                v{v}
                {v === targets[0].latest_version ? " · latest" : ""}
              </option>
            ))}
          </select>
        </label>
      )}
      <div className="table-wrap panel dp-plan">
        <table>
          <thead>
            <tr>
              <th>Endpoint</th>
              <th>Assigned policy</th>
              <th>Desired now</th>
              <th>New target</th>
            </tr>
          </thead>
          <tbody>
            {targets.map((r) => (
              <tr key={r.id}>
                <td>{r.hostname}</td>
                <td>{r.policy_name || "—"}</td>
                <td>{revision(r.desired_version)}</td>
                <td>
                  {action === "clear"
                    ? "Clear"
                    : action === "pin"
                      ? revision(next)
                      : !r.eligible
                        ? "Blocked"
                        : revision(r.latest_version)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {action === "latest" && issues.length > 0 ? (
        <p className="dp-caution">
          {issues.length} ineligible. {issues[0].hostname} ·{" "}
          {issues[0].issue || "Check assignment and compatibility."} Review the
          selection or choose a compatible revision.
        </p>
      ) : null}
      <p className={action === "clear" ? "dp-caution" : "muted"}>
        {action === "clear"
          ? "This requests removal of managed rules on the next successful check-in. Locally configured rules stay in place. Offline sensors may keep the previous revision."
          : action === "latest"
            ? "This removes revision pins and follows future publications. Each sensor checks its assigned policy on its next poll. Wait for a matching report before relying on delivery."
            : "This keeps the selected revision until you change delivery. Future publications will be skipped. The sensor validates the revision before applying it."}
      </p>
      {!clearable && targets.some((h) => h.enabled) && (
        <p className="small">
          To clear managed rules, select only endpoints with delivery enabled.
        </p>
      )}
      {!canPin && targets.length > 1 && (
        <p className="small">
          For a rollback, select detection endpoints with the same assigned
          policy.
        </p>
      )}
      {error && (
        <div role="alert" className="error">
          {error}
        </div>
      )}
      <div className="actions">
        <button disabled={saving} onClick={back}>
          Cancel
        </button>
        <button
          className={action === "clear" ? "danger" : "primary"}
          disabled={saving || blocked}
          onClick={submit}
        >
          {saving
            ? "Saving…"
            : action === "clear"
              ? "Request clear"
              : action === "pin"
                ? "Pin revision"
                : "Follow latest"}
        </button>
      </div>
    </div>
  );
}

function Details({
  id,
  edit,
  targets,
  close,
  go,
  admin,
  demo,
  saved,
}: {
  id: number;
  edit: boolean;
  targets: Deployment[];
  close: () => void;
  go: PageProps["go"];
  admin: boolean;
  demo: boolean;
  saved: (count: number) => void;
}) {
  const [configure, change] = useState(edit);
  const [tick, reload] = useState(0);
  const { data, failure } = useReports<Detail>("/deployments/" + id, tick);
  const items = targets.length ? targets : data ? [data] : [];
  return (
    <Modal
      width={720}
      title={
        configure ? "Configure delivery" : data?.hostname || "Deployment report"
      }
      onClose={close}
    >
      <div className="dp-view stack">
        {failure && (
          <Problem failure={failure} retry={() => reload((x) => x + 1)} />
        )}
        {!data ? (
          !failure && <Loading />
        ) : configure && admin ? (
          !failure && (
            <Change
              targets={items}
              versions={data.versions}
              demo={demo}
              back={() => (edit ? close() : change(false))}
              saved={saved}
            />
          )
        ) : (
          <Report
            data={data}
            go={go}
            admin={admin && !failure}
            edit={() => change(true)}
          />
        )}
      </div>
    </Modal>
  );
}

function choices(items: Deployment[], kind: "group" | "policy") {
  const rows = new Map<string, string>();
  for (const row of items) {
    const id = kind === "group" ? row.group_id : row.policy_id;
    const name = kind === "group" ? row.group_name : row.policy_name;
    if (id && name) rows.set(String(id), name);
  }
  return [...rows.entries()].sort((a, b) => a[1].localeCompare(b[1]));
}

export default function Deployments({ params, user, go, demo }: PageProps) {
  const admin = user.role === "admin";
  const [tick, reload] = useState(0);
  const refresh = () => reload((t) => t + 1);
  const { data, failure, at } = useReports<{
    items: Deployment[];
    total: number;
  }>("/deployments", tick);
  const [search, setSearch] = useState(params.get("q") || "");
  const [policy, setPolicy] = useState(params.get("policy") || "");
  const [group, setGroup] = useState(params.get("group") || "");
  const [state, setState] = useState(
    states.find((s) => s === params.get("state")) || "",
  );
  const [selected, select] = useState<number[]>([]);
  const [editing, edit] = useState<Deployment[]>([]);
  const [success, setSuccess] = useState("");
  const [page, setPage] = useState(
    Math.max(0, Math.floor(Number(params.get("page")) || 0)),
  );
  const size = 25;
  const all = data?.items ?? [];
  const policies = choices(all, "policy");
  const groups = choices(all, "group");
  const matched = all.filter(
    (h) =>
      (!policy || (h.policy_id ? String(h.policy_id) : "none") === policy) &&
      (!group || (h.group_id ? String(h.group_id) : "none") === group) &&
      h.hostname.toLowerCase().includes(search.trim().toLowerCase()),
  );
  const filtered = matched.filter((h) => !state || h.state === state);
  const start =
    Math.max(0, Math.min(page, Math.ceil(filtered.length / size) - 1)) * size;
  const rows = filtered.slice(start, start + size);
  const selectable = rows.filter((h) => h.mode === "detections");
  const targets = selectable.filter((h) => selected.includes(h.id));
  const id = Number(params.get("id") || params.get("endpoint"));
  const detail = Number.isSafeInteger(id) && id > 0 ? id : 0;
  const open = (id: number) =>
    go("deployments", {
      id: String(id),
      ...(group && { group }),
      ...(policy && { policy }),
      ...(search && { q: search }),
      ...(state && { state }),
      page: String(start / size),
    });
  function reset() {
    select([]);
    setPage(0);
    setSuccess("");
  }
  function close() {
    edit([]);
    if (detail)
      go(
        "deployments",
        Object.fromEntries(
          [...params].filter(([k]) => !["id", "endpoint"].includes(k)),
        ),
      );
  }
  function saved(count: number) {
    select([]);
    edit([]);
    refresh();
    setSuccess(
      "Saved delivery preferences for " +
        count +
        " endpoint" +
        (count === 1 ? "" : "s") +
        ". " +
        (demo
          ? "Changes affect demo data only."
          : "Check the report after the next heartbeat."),
    );
  }
  return (
    <>
      <Header
        title="Policy deployments"
        subtitle="Compare the assigned policy with the last revision reported by each sensor."
      >
        {guide()}
        <button onClick={refresh}>
          <RefreshCw />
          Refresh
        </button>
      </Header>
      <div className="stack dp-root">
        {failure && <Problem failure={failure} retry={refresh} />}
        {!data ? (
          !failure && <Loading />
        ) : (
          <>
            <div className="toolbar small">
              <span>
                This page manages the optional native build. For stock Fibratus
                use <a href="#endpoint-rules">Endpoint rules</a> or a manual
                export.
              </span>
              <span title={at}>Updated {when(at)} · Every 30s</span>
            </div>
            {success && (
              <div role="status" className="dp-saved">
                {success}
              </div>
            )}
            <section className="panel">
              <div className="dp-filter row">
                <div className="dp-search">
                  <Search />
                  <input
                    type="search"
                    aria-label="Search endpoints"
                    placeholder="Search endpoints…"
                    value={search}
                    onChange={(e) => {
                      setSearch(e.target.value);
                      reset();
                    }}
                  />
                </div>
                <select
                  aria-label="Host group"
                  value={group}
                  onChange={(e) => {
                    setGroup(e.target.value);
                    reset();
                  }}
                >
                  <option value="">All host groups</option>
                  <option value="none">No group</option>
                  {group &&
                    group !== "none" &&
                    !groups.some(([k]) => k === group) && (
                      <option value={group}>Group #{group}</option>
                    )}
                  {groups.map(([key, label]) => (
                    <option key={key} value={key}>
                      {label}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Assigned policy"
                  value={policy}
                  onChange={(e) => {
                    setPolicy(e.target.value);
                    reset();
                  }}
                >
                  <option value="">All policies</option>
                  <option value="none">No policy</option>
                  {policy &&
                    policy !== "none" &&
                    !policies.some(([k]) => k === policy) && (
                      <option value={policy}>Policy #{policy}</option>
                    )}
                  {policies.map(([key, label]) => (
                    <option key={key} value={key}>
                      {label}
                    </option>
                  ))}
                </select>
                {(search || group || policy || state) && (
                  <button
                    className="ghost"
                    onClick={() => {
                      reset();
                      setSearch("");
                      setGroup("");
                      setPolicy("");
                      setState("");
                    }}
                  >
                    Reset
                  </button>
                )}
              </div>
              <div
                className="row dp-status"
                role="group"
                aria-label="Filter by deployment state"
              >
                {["", ...states].map((key) => (
                  <button
                    className="ghost"
                    key={key}
                    aria-pressed={state === key}
                    onClick={() => {
                      setState(key);
                      reset();
                    }}
                  >
                    {key ? (
                      <span className={"badge b-" + key}>{key}</span>
                    ) : (
                      "All"
                    )}
                    <span>
                      {key
                        ? matched.filter((r) => r.state === key).length
                        : matched.length}
                    </span>
                  </button>
                ))}
              </div>
              {admin && targets.length > 0 && (
                <div className="toolbar dp-selection">
                  <div className="row">
                    <strong>{targets.length} selected</strong>
                    <button className="ghost" onClick={() => select([])}>
                      Deselect
                    </button>
                  </div>
                  <button
                    className="primary"
                    disabled={!!failure}
                    onClick={() => edit(targets)}
                  >
                    <Settings2 />
                    Configure delivery
                  </button>
                </div>
              )}
              {!rows.length ? (
                <Empty>
                  {all.length ? (
                    "No endpoints match the current filters."
                  ) : (
                    <>
                      No endpoints enrolled.{" "}
                      <a href="#endpoints">Open inventory</a>
                    </>
                  )}
                </Empty>
              ) : (
                <div className="table-wrap">
                  <table className="dp-table">
                    <thead>
                      <tr>
                        {admin && (
                          <th>
                            <input
                              type="checkbox"
                              aria-label="Select detection endpoints on this page"
                              disabled={!selectable.length}
                              checked={
                                targets.length > 0 &&
                                targets.length === selectable.length
                              }
                              ref={(node) => {
                                if (node)
                                  node.indeterminate =
                                    targets.length > 0 &&
                                    targets.length < selectable.length;
                              }}
                              onChange={(e) =>
                                select(
                                  e.target.checked
                                    ? selectable.map((h) => h.id)
                                    : [],
                                )
                              }
                            />
                          </th>
                        )}
                        <th>Endpoint</th>
                        <th>State</th>
                        <th>Assigned policy</th>
                        <th>Desired</th>
                        <th>Reported</th>
                        <th>Last heartbeat</th>
                        <th>Sensor</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((h) => (
                        <tr
                          key={h.id}
                          className="clickable"
                          onClick={() => open(h.id)}
                        >
                          {admin && (
                            <td onClick={(e) => e.stopPropagation()}>
                              <input
                                type="checkbox"
                                aria-label={"Select " + h.hostname}
                                disabled={h.mode !== "detections"}
                                checked={
                                  h.mode === "detections" &&
                                  selected.includes(h.id)
                                }
                                onChange={(e) =>
                                  select(
                                    e.target.checked
                                      ? [...selected, h.id]
                                      : selected.filter((id) => id !== h.id),
                                  )
                                }
                              />
                            </td>
                          )}
                          <td>
                            <button className="dp-link" title={h.hostname}>
                              {h.hostname}
                            </button>
                            <small title={h.group_name || ""}>
                              {h.group_name || "No group"}
                            </small>
                          </td>
                          <td title={h.reason}>
                            <Badge value={h.state} />
                          </td>
                          <td title={h.policy_name || ""}>
                            <span className="dp-policy">
                              {h.policy_name || "—"}
                            </span>
                            <small>
                              {h.mode === "raw"
                                ? "Raw mode"
                                : h.enabled
                                  ? h.pinned_version
                                    ? "Pinned"
                                    : "Follow latest"
                                  : "Delivery disabled"}
                            </small>
                          </td>
                          <td>
                            {h.pinned_version && (
                              <Pin size={12} aria-label="Pinned" />
                            )}{" "}
                            {revision(h.desired_version)}
                          </td>
                          <td>{observed(h)}</td>
                          <td title={h.heartbeat || ""}>{when(h.heartbeat)}</td>
                          <td>{h.version || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <footer className="toolbar dp-footer">
                <span className="small">
                  {filtered.length ? start + 1 : 0}–{start + rows.length} of{" "}
                  {filtered.length} endpoints
                </span>
                <div className="row">
                  <button
                    className="icon"
                    aria-label="Previous page"
                    disabled={!start}
                    onClick={() => {
                      select([]);
                      setPage(start / size - 1);
                    }}
                  >
                    <ChevronLeft />
                  </button>
                  <button
                    className="icon"
                    aria-label="Next page"
                    disabled={start + size >= filtered.length}
                    onClick={() => {
                      select([]);
                      setPage(start / size + 1);
                    }}
                  >
                    <ChevronRight />
                  </button>
                </div>
              </footer>
            </section>
          </>
        )}
        {(detail > 0 || editing.length > 0) && (
          <Details
            key={(detail || editing[0].id) + "-" + tick}
            id={detail || editing[0].id}
            edit={!!editing.length}
            targets={editing}
            close={close}
            go={go}
            admin={admin}
            demo={demo}
            saved={saved}
          />
        )}
      </div>
    </>
  );
}
