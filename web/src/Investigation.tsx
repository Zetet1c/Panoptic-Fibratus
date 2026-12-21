import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import {
  Activity,
  ArrowRight,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Columns3,
  Download,
  GitBranch,
  ListFilter,
  Monitor,
  Network,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import {
  api,
  type PageProps,
  Header,
  Modal,
  Badge,
  Empty,
  when,
  download,
} from "./ui";
import "./investigations.css";
import { Fields, useQuery, type Endpoint } from "./inventoryShared";
import { HostPage, type Host, hostTab } from "./HostPage";

function useMutation() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run(task: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await task();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }
  return {
    busy,
    run,
    warning: error && (
      <div role="alert" className="error">
        {error}
      </div>
    ),
  };
}

function Filter({
  name,
  value,
  options,
  change,
}: {
  name: string;
  value: string;
  options: (string | [string, string])[];
  change: (value: string) => void;
}) {
  return (
    <select
      aria-label={name}
      value={value}
      onChange={(e) => change(e.target.value)}
    >
      <option value="">All {name.toLowerCase()}</option>
      {options.map((v) => {
        const [key, label] =
          typeof v === "string" ? [v, v[0]?.toUpperCase() + v.slice(1)] : v;
        return (
          <option key={key} value={key}>
            {label}
          </option>
        );
      })}
    </select>
  );
}

function SearchBar({
  value,
  placeholder,
  search,
}: {
  value: string;
  placeholder: string;
  search: (q: string) => void;
}) {
  const [query, setQuery] = useState(value);
  useEffect(() => setQuery(value), [value]);
  return (
    <form
      className="inv-search"
      role="search"
      onSubmit={(e) => {
        e.preventDefault();
        search(query.trim());
      }}
    >
      <input
        aria-label={placeholder}
        placeholder={placeholder}
        value={query}
        type="search"
        onChange={(e) => setQuery(e.target.value)}
      />
      <button className="icon ghost" title="Search" aria-label="Search">
        <Search size={16} />
      </button>
    </form>
  );
}

function fileCSV(rows: unknown[][]) {
  // Neutralize formula prefixes in endpoint-controlled cells before opening in a spreadsheet.
  return rows
    .map((row) =>
      row
        .map((cell) => {
          let value = String(cell ?? "");
          if (/^\s*[=+@-]|^[\t\r\n]/.test(value)) value = "'" + value;
          return '"' + value.replaceAll('"', '""') + '"';
        })
        .join(","),
    )
    .join("\r\n");
}

type Policy = { id: number; name: string; published_version: number | null };
type Group = {
  id: number;
  name: string;
  policy_id: number | null;
  policy_name: string;
  count: number;
};
type RecordItem = {
  id: number;
  endpoint_id: number;
  hostname: string;
  timestamp: string;
  received: string;
  category: string;
  name: string;
  severity: string;
  process: string;
  parent: string;
  command_line: string;
  username: string;
  tactic: string;
  technique: string;
  action: string;
  pid: number | null;
  ppid: number | null;
  status: string;
  assignee: string;
  tags: string[];
  raw: unknown;
  comments?: { username: string; timestamp: string; body: string }[];
};
type Results<T> = { items: T[]; total: number };
type Filters = Record<string, string>;
type Change = (values: Filters) => void;
type Props = PageProps & {
  filters: Filters;
  change: Change;
  refresh: number;
  reload: () => void;
  admin: boolean;
  triage: boolean;
};
const statuses = [
  "New",
  "In progress",
  "Investigating",
  "Resolved",
  "True positive",
  "Benign positive",
  "False positive",
];
const severities = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
  "unknown",
];
const tags = (v: string) =>
  Array.from(
    new Set(
      v
        .split(",")
        .map((tag) => tag.trim())
        .filter(Boolean),
    ),
  );
const clean = (values: Filters) =>
  Object.fromEntries(Object.entries(values).filter(([, v]) => v));
const numberOrNull = (value: string) => (value ? Number(value) : null);
const local = (iso: string) => {
  const d = new Date(iso);
  return Number.isFinite(+d)
    ? new Date(+d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
    : "";
};
const iso = (date: string) => (date ? new Date(date).toISOString() : "");
const query = (values: Filters) =>
  new URLSearchParams(clean(values)).toString();

export default function Investigation(props: PageProps) {
  const { page, params, user, go } = props;
  const [refresh, setRefresh] = useState(0);
  const filters: Filters = {};
  const aliases: Filters = {
    endpoint: "endpoint_id",
    from: "since",
    to: "until",
  };
  for (const [key, v] of params) {
    if (
      [
        "id",
        "action",
        "limit",
        "offset",
        "sort",
        "order",
        "q",
        "group_id",
        "health",
        "activity",
        "status",
        "category",
        "process",
        "name",
        "tactic",
        "technique",
        "assignee",
        "severity",
        "endpoint",
        "endpoint_id",
        "from",
        "to",
        "since",
        "until",
        "view",
      ].includes(key) &&
      v
    )
      filters[aliases[key] || key] = v;
  }
  const change: Change = (values) => {
    const keep = Object.keys(values).every((k) =>
      ["id", "action", "view"].includes(k),
    );
    go(page, clean({ ...filters, ...(!keep && { offset: "" }), ...values }));
  };
  const context = {
    ...props,
    filters,
    change,
    refresh,
    reload: () => setRefresh((n) => n + 1),
    admin: user.role === "admin",
    triage: ["admin", "analyst"].includes(user.role),
  };
  if (page === "groups") return <Groups {...context} />;
  if (page === "endpoints" || page === "sensors")
    return <Inventory key={page} {...context} />;
  return <Records key={page} {...context} />;
}

function Pager({
  filters,
  change,
  total,
}: {
  filters: Filters;
  change: Change;
  total: number;
}) {
  const limit = Number(filters.limit || 25),
    offset = Number(filters.offset || 0);
  return (
    <footer className="toolbar inv-pages">
      <span className="small muted">
        {total ? Math.min(total, offset + 1) : 0}–
        {Math.min(total, offset + limit)} of {total.toLocaleString()} records
      </span>
      <div className="row">
        <select
          aria-label="Rows per page"
          value={limit}
          onChange={(e) => change({ limit: e.target.value })}
        >
          {[25, 50, 100, 250, 500].map((n) => (
            <option key={n} value={n}>
              {n} rows
            </option>
          ))}
        </select>
        <button
          className="icon"
          aria-label="Previous page"
          disabled={!offset}
          onClick={() =>
            change({ offset: String(Math.max(offset - limit, 0)) })
          }
        >
          <ChevronLeft size={16} />
        </button>
        <button
          className="icon"
          aria-label="Next page"
          disabled={offset + limit >= total}
          onClick={() => change({ offset: String(offset + limit) })}
        >
          <ChevronRight size={16} />
        </button>
      </div>
    </footer>
  );
}

function CheckBox({
  name,
  checked,
  toggle,
}: {
  name: string;
  checked: boolean;
  toggle: () => void;
}) {
  return (
    <input
      type="checkbox"
      className="inv-check"
      aria-label={name}
      checked={checked}
      onClick={(e) => e.stopPropagation()}
      onChange={toggle}
    />
  );
}

function useSelection(path: string) {
  const [selected, select] = useState<number[]>([]);
  useEffect(() => select([]), [path]);
  function box({ id }: { id: number }) {
    return (
      <CheckBox
        name={"Select #" + id}
        checked={selected.includes(id)}
        toggle={() =>
          select((ids) =>
            ids.includes(id) ? ids.filter((i) => i !== id) : [...ids, id],
          )
        }
      />
    );
  }
  function all(items: { id: number }[]) {
    return (
      <CheckBox
        name="Select page"
        checked={!!items.length && selected.length === items.length}
        toggle={() =>
          select(selected.length === items.length ? [] : items.map((i) => i.id))
        }
      />
    );
  }
  return { selected, clear: () => select([]), box, all };
}

function PolicySelect({
  value,
  policies,
  change,
  empty = "Inherit group policy",
}: {
  value: string;
  policies: Policy[];
  change: (value: string) => void;
  empty?: string;
}) {
  return (
    <label>
      Detection policy
      <select value={value} onChange={(e) => change(e.target.value)}>
        <option value="">{empty}</option>
        {policies
          .filter((p) => p.published_version)
          .map((p) => (
            <option value={p.id} key={p.id}>
              {p.name} · v{p.published_version}
            </option>
          ))}
      </select>
    </label>
  );
}
function GroupSelect({
  value,
  groups,
  change,
}: {
  value: string;
  groups: Group[];
  change: (value: string) => void;
}) {
  return (
    <select
      aria-label="Host group"
      value={value}
      onChange={(e) => change(e.target.value)}
    >
      <option value="">Ungrouped</option>
      {groups.map((g) => (
        <option value={g.id} key={g.id}>
          {g.name}
        </option>
      ))}
    </select>
  );
}

function Groups({ admin, go, filters, change, refresh, reload }: Props) {
  const { data, fallback } = useQuery<Results<Group>>("/groups", refresh);
  const policies = useQuery<Results<Policy>>(admin ? "/policies" : "", refresh);
  const [q, setQ] = useState("");
  const groups = data?.items.filter((g) =>
    [g.name, g.policy_name].join(" ").toLowerCase().includes(q.toLowerCase()),
  );
  const editing = data?.items.find((g) => String(g.id) === filters.id);
  const { busy, warning, run } = useMutation();
  return (
    <>
      <Header
        title="Host groups"
        subtitle="Organize endpoints and assign a default detection policy."
      >
        {admin && (
          <button className="primary" onClick={() => change({ action: "add" })}>
            <Plus size={16} />
            Create group
          </button>
        )}
      </Header>
      <div className="stack">
        <SearchBar
          value={q}
          search={setQ}
          placeholder="Search groups and policies"
        />
        {!groups ? (
          fallback
        ) : !groups.length ? (
          <Empty>{q ? "No matching groups." : "No host groups yet."}</Empty>
        ) : (
          <div className="inv-cards">
            {groups.map((g) => (
              <section key={g.id} className="panel pad stack">
                <div className="toolbar">
                  <div className="row">
                    <Network size={17} />
                    <h2>{g.name}</h2>
                  </div>
                  {admin && (
                    <button onClick={() => change({ id: String(g.id) })}>
                      Edit
                    </button>
                  )}
                </div>
                <Fields
                  values={{ "Desired policy": g.policy_name || "Unassigned" }}
                />
                <div>
                  <button
                    className="inv-link"
                    onClick={() => go("endpoints", { group_id: String(g.id) })}
                  >
                    {g.count} endpoint{g.count === 1 ? "" : "s"}{" "}
                    <ArrowRight size={14} />
                  </button>
                </div>
              </section>
            ))}
          </div>
        )}
      </div>
      {admin && (editing || filters.action === "add") && (
        <Modal
          title={editing ? "Edit group" : "Create group"}
          onClose={() => change({ action: "", id: "" })}
        >
          {!policies.data ? (
            policies.fallback
          ) : (
            <GroupForm
              group={editing}
              policies={policies.data.items}
              busy={busy}
              warning={warning}
              save={(values) =>
                run(async () => {
                  await api(
                    editing ? "/groups/" + editing.id : "/groups",
                    editing ? "PATCH" : "POST",
                    values,
                  );
                  change({ action: "", id: "" });
                  reload();
                })
              }
            />
          )}
        </Modal>
      )}
    </>
  );
}
function GroupForm({
  group,
  policies,
  busy,
  warning,
  save,
}: {
  group?: Group;
  policies: Policy[];
  busy: boolean;
  warning: ReactNode;
  save: (v: object) => void;
}) {
  const [name, setName] = useState(group?.name || "");
  const [policy, setPolicy] = useState(String(group?.policy_id || ""));
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        save({ name: name.trim(), policy_id: numberOrNull(policy) });
      }}
    >
      <label>
        Group name
        <input
          autoFocus
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </label>
      <PolicySelect
        value={policy}
        policies={policies}
        change={setPolicy}
        empty="No default policy"
      />
      <p className="inv-help">
        Only published policies are available. The group default applies to
        endpoints without a policy override. Managed endpoints following the
        latest revision pick up changes automatically.
      </p>
      {warning}
      <div className="actions">
        <button disabled={busy} className="primary">
          {group ? "Save changes" : "Create group"}
        </button>
      </div>
    </form>
  );
}

const columns = {
  checked: "Last check-in",
  service: "Last service state",
  health: "Sensor health",
  last_seen: "Latest receipt",
  activity: "Traffic",
  alerts: "Detections",
  events: "Events",
  group_name: "Group",
  policy_name: "Desired policy",
  mode: "Collection",
  ip: "IP address",
  os: "OS",
  version: "Fibratus",
  first_seen: "First receipt",
  last_alert: "Last detection",
  last_event: "Last event",
  tags: "Tags",
  created: "Created",
  id: "ID",
};
type Column = keyof typeof columns;
const sortable = [
  "hostname",
  "created",
  "checked",
  "last_seen",
  "alerts",
  "events",
  "health",
  "group_name",
  "policy_name",
  "mode",
  "id",
];

function Inventory(props: Props) {
  const { page, filters, admin, go, refresh, change, reload } = props;
  const sensors = page === "sensors";
  const { id, action, ...params } = filters;
  const path = "/endpoints?" + query({ limit: "25", ...params });
  const { data, fallback } = useQuery<Results<Endpoint>>(path, refresh);
  const groups = useQuery<Results<Group>>("/groups", refresh);
  const policies = useQuery<Results<Policy>>(
    admin && ["add", "edit"].includes(action) ? "/policies" : "",
    refresh,
  );
  const endpoint = useQuery<Host>(
    id && /^\d+$/.test(id) ? "/endpoints/" + id : "",
    refresh,
  );
  const { selected, clear, box, all } = useSelection(path);
  const [group, setGroup] = useState("");
  const { busy, warning, run } = useMutation();
  const defaults: Column[] = sensors
    ? ["health", "checked", "last_seen", "last_alert", "last_event"]
    : [
        "health",
        "checked",
        "last_seen",
        "alerts",
        "group_name",
        "policy_name",
        "mode",
      ];
  const preference =
    "panoptic.columns." + props.demo + "." + props.user.username + "." + page;
  const [visible, setVisible] = useState<Column[]>(() => {
    try {
      const stored = localStorage.getItem(preference);
      if (stored !== null)
        return Array.from(
          new Set(
            stored
              .split(",")
              .filter((k): k is Column => Object.hasOwn(columns, k)),
          ),
        );
    } catch {
      /* Private browsing may block local preferences. */
    }
    return defaults;
  });
  useEffect(() => {
    try {
      localStorage.setItem(preference, visible.join(","));
    } catch {
      /* Remain usable in memory. */
    }
  }, [preference, visible]);
  const order = (key: string) =>
    sortable.includes(key) ? (
      <button
        className="inv-sort"
        onClick={() =>
          change({
            sort: key,
            order:
              key === params.sort && params.order === "asc" ? "desc" : "asc",
          })
        }
      >
        {key === "hostname" ? "Hostname" : columns[key as Column]}{" "}
        {params.sort === key ? (params.order === "asc" ? "↑" : "↓") : ""}
      </button>
    ) : (
      columns[key as Column]
    );
  const back = "#" + page + (query(params) ? "?" + query(params) : "");
  const close = () => {
    if (id) {
      const current = new URLSearchParams(props.params);
      current.delete("action");
      go(page, Object.fromEntries(current));
      if (action === "rotate") reload();
    } else {
      change({ action: "" });
      if (action === "add") reload();
    }
  };
  const openHost = (e: Endpoint, tab = "") =>
    go(page, clean({ ...params, id: String(e.id), tab }));

  const items = data?.items || [];
  function cell(e: Endpoint, key: Column) {
    const value = e[key];
    if (key === "health")
      return (
        <span title={e.reason}>
          <Badge value={e.health} />
        </span>
      );
    if (
      [
        "checked",
        "last_seen",
        "last_alert",
        "last_event",
        "created",
        "first_seen",
      ].includes(key)
    )
      return when(value ? String(value) : null);
    if (key === "alerts" || key === "events")
      return (
        <button
          className="inv-link"
          onClick={(ev) => {
            ev.stopPropagation();
            if (key === "alerts") openHost(e, "detections");
            else go(key, { endpoint: String(e.id) });
          }}
        >
          {value}
        </button>
      );
    if (key === "mode")
      return e.mode === "raw" ? "Raw telemetry" : "Detections";
    return (Array.isArray(value) ? value.join(", ") : value) || "—";
  }
  return (
    <>
      <div hidden={!!id}>
        <Header
          title={sensors ? "Sensor health" : "All endpoints"}
          subtitle={
            sensors
              ? "Compare service check-ins with traffic received by this console. Open a host to inspect its rules."
              : "Manage Windows hosts, collection modes and desired policy assignments."
          }
        >
          <button className="icon" aria-label="Refresh" onClick={reload}>
            <RefreshCw size={16} />
          </button>
          <button
            disabled={!items.length}
            title="Export visible columns on this page"
            onClick={() =>
              download(
                "endpoints.csv",
                fileCSV([
                  ["Hostname", ...visible.map((k) => columns[k])],
                  ...items.map((e) => [
                    e.hostname,
                    ...visible.map((k) => e[k]),
                  ]),
                ]),
              )
            }
          >
            <Download size={16} />
            Export page
          </button>
          {sensors && (
            <button onClick={() => go("deployments")}>Deployments</button>
          )}
          {admin && !sensors && (
            <>
              <button
                title="Manual configuration"
                onClick={() => change({ action: "add" })}
              >
                Add endpoint
              </button>
              <button className="primary" onClick={() => go("enrollment")}>
                <Plus size={16} />
                Enroll sensor
              </button>
            </>
          )}
        </Header>
        <div className="stack">
          {sensors && (
            <div className="panel pad">
              <Fields
                values={{
                  Running:
                    "Windows reported a running service within 15 minutes.",
                  Unknown:
                    "No recent service report. Traffic alone cannot verify health.",
                  Stale:
                    "Managed check-in overdue or no traffic for 24 hours on a legacy host.",
                  Degraded:
                    "Review setup, service, inventory or ingestion errors.",
                }}
              />
            </div>
          )}
          <section className="panel">
            <div className="row inv-tools">
              <SearchBar
                value={params.q || ""}
                search={(q) => change({ q })}
                placeholder="Search endpoints"
              />
              <Filter
                name="Groups"
                value={params.group_id || ""}
                options={(groups.data?.items || []).map((g) => [
                  String(g.id),
                  g.name,
                ])}
                change={(group_id) => change({ group_id })}
              />
              <Filter
                name="Health states"
                value={params.health || ""}
                options={["Running", "Unknown", "Stale", "Degraded"]}
                change={(health) => change({ health })}
              />
              <Filter
                name="Traffic"
                value={params.activity || ""}
                options={["active", "stale", "unknown"]}
                change={(activity) => change({ activity })}
              />
              <button
                title="Select columns"
                onClick={() => change({ action: "columns" })}
              >
                <Columns3 size={15} />
                Columns
              </button>
              {Object.keys(params).length > 0 && (
                <button className="ghost" onClick={() => go(page)}>
                  Reset
                </button>
              )}
            </div>
            {!!selected.length && groups.data && (
              <div className="inv-bulk row">
                <strong>{selected.length} selected</strong>
                <GroupSelect
                  groups={groups.data.items}
                  value={group}
                  change={setGroup}
                />
                <button
                  disabled={busy}
                  onClick={() =>
                    run(async () => {
                      await api("/endpoints", "PATCH", {
                        ids: selected,
                        group_id: numberOrNull(group),
                      });
                      clear();
                      reload();
                    })
                  }
                >
                  Apply group
                </button>
                <button onClick={clear}>Cancel</button>
                {warning}
              </div>
            )}
            {!data ? (
              fallback
            ) : !items.length ? (
              <Empty>
                {Object.keys(params).length
                  ? "No matching endpoints. Adjust your filters."
                  : "No endpoints yet. Add a Windows host to begin collecting telemetry."}
              </Empty>
            ) : (
              <div className="table-wrap">
                <table className="inv-table">
                  <thead>
                    <tr>
                      {admin && <th>{all(items)}</th>}
                      <th className="host-sticky">{order("hostname")}</th>
                      {sensors && <th>Reason</th>}
                      {visible.map((k) => (
                        <th key={k}>{order(k)}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((e) => (
                      <tr
                        className="clickable"
                        key={e.id}
                        onClick={() => openHost(e, sensors ? "health" : "")}
                      >
                        {admin && <td>{box(e)}</td>}
                        <td className="host-sticky">
                          <button
                            className="inv-link inv-white"
                            title={e.hostname}
                          >
                            <Monitor size={15} />
                            {e.hostname}
                          </button>
                        </td>
                        {sensors && (
                          <td style={{ whiteSpace: "normal", minWidth: 220 }}>
                            {e.reason}
                          </td>
                        )}
                        {visible.map((k) => (
                          <td key={k}>{cell(e, k)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {data && (
              <Pager total={data.total} filters={params} change={change} />
            )}
          </section>
        </div>
      </div>
      {id &&
        (!endpoint.data ? (
          <div className="stack">
            <div>
              <a href={back}>
                ← Back to {sensors ? "sensor health" : "all endpoints"}
              </a>
            </div>
            {/^\d+$/.test(id) ? (
              endpoint.fallback
            ) : (
              <div className="error">Invalid endpoint ID</div>
            )}
          </div>
        ) : (
          <Device
            key={id}
            parent={props}
            host={endpoint.data}
            items={items}
            back={back}
          />
        ))}
      {!id && action === "columns" && (
        <Modal title="Visible columns" onClose={close}>
          <div className="inv-grid">
            {(Object.keys(columns) as Column[]).map((k) => (
              <label key={k} className="row">
                <CheckBox
                  name={columns[k]}
                  checked={visible.includes(k)}
                  toggle={() =>
                    setVisible((v) =>
                      v.includes(k) ? v.filter((c) => c !== k) : [...v, k],
                    )
                  }
                />
                {columns[k]}
              </label>
            ))}
          </div>
          <div className="actions">
            <button onClick={() => setVisible(defaults)}>
              Restore defaults
            </button>
            <button className="primary" onClick={close}>
              Done
            </button>
          </div>
        </Modal>
      )}
      {admin &&
        ((action === "add" && !id) ||
          (id &&
            endpoint.data &&
            (action === "rotate" || action === "edit"))) && (
          <Modal
            width={700}
            key={action + id}
            title={
              action === "edit"
                ? "Edit endpoint"
                : id
                  ? "Rotate endpoint credential"
                  : "Add endpoint"
            }
            onClose={close}
          >
            {!groups.data ? (
              groups.fallback
            ) : action !== "rotate" && !policies.data ? (
              policies.fallback
            ) : action === "edit" && endpoint.data ? (
              <EditEndpoint
                e={endpoint.data}
                groups={groups.data.items}
                policies={policies.data?.items || []}
                close={close}
                reload={reload}
              />
            ) : (
              <Onboard
                parent={props}
                groups={groups.data.items}
                policies={policies.data?.items || []}
                endpoint={endpoint.data}
              />
            )}
          </Modal>
        )}
    </>
  );
}

type OnboardProps = {
  parent: Props;
  groups: Group[];
  policies: Policy[];
  endpoint?: Endpoint;
};
function Onboard({ parent, groups, policies, endpoint }: OnboardProps) {
  const { demo, filters, change, reload } = parent;
  const [hostname, setHostname] = useState(endpoint?.hostname || "");
  const [mode, setMode] = useState(endpoint?.mode || "detections");
  const [origin, setOrigin] = useState(
    location.protocol === "https:" ? location.origin : "",
  );
  const [group, setGroup] = useState(filters.group_id || "");
  const [policy, setPolicy] = useState("");
  const [result, setResult] = useState<{ id: number; config: string }>();
  const [verification, setVerification] = useState("");
  const { busy, warning, run } = useMutation();
  function submit(e: FormEvent) {
    e.preventDefault();
    run(async () => {
      setResult(
        endpoint
          ? await api("/endpoints/" + endpoint.id + "/rotate", "POST", {
              origin,
            })
          : await api("/endpoints", "POST", {
              hostname: hostname.trim(),
              origin,
              mode,
              group_id: numberOrNull(group),
              policy_id: numberOrNull(policy),
            }),
      );
    });
  }
  if (result)
    return (
      <div className="stack">
        <p className="inv-help">
          {demo
            ? "Demo only. This configuration cannot receive real data."
            : "Save this configuration now. The credential is shown only once. Transfer it securely and restrict access to the service and administrators."}
        </p>
        <pre className="inv-code">{result.config}</pre>
        <button
          className="primary"
          onClick={() =>
            download("panoptic-" + result.id + ".yml", result.config)
          }
        >
          <Download size={16} />
          Download YAML
        </button>
        <h3>Configure Fibratus v3.1.1 on {hostname}</h3>
        <p className="inv-help">
          First, confirm the Windows machine trusts the HTTPS certificate.
          Restrict YAML and backups to administrators and SYSTEM. Follow the{" "}
          <a target="_blank" rel="noreferrer" href="/guide/FIBRATUS_SETUP.md">
            Windows setup guide
          </a>{" "}
          to back up the active file and prepare a separate candidate.
        </p>
        <p className="inv-help">
          Merge the generated keys into the candidate, keeping existing rule
          paths and local alert senders. Leave only the HTTP output enabled.
          Validate the candidate before approving the change and restarting the
          service.
        </p>
        <pre className="inv-code">
          {
            '& "$env:ProgramFiles\\Fibratus\\Bin\\fibratus.exe" rules validate --config-file $candidate'
          }
        </pre>
        <p className="inv-help">
          {mode === "detections"
            ? "Trigger a benign test rule after deployment. A quiet host sends nothing until a rule matches."
            : "Check Event explorer for recent activity after deployment."}
        </p>
        {verification && <div role="status">{verification}</div>}
        {warning}
        <div className="actions">
          {!demo && (
            <button
              disabled={busy}
              onClick={() =>
                run(async () => {
                  const check = await api<Endpoint>("/endpoints/" + result.id);
                  setVerification(
                    check.last_seen && check.last_seen !== endpoint?.last_seen
                      ? "Traffic received " + when(check.last_seen)
                      : "No new traffic received yet.",
                  );
                })
              }
            >
              Verify connection
            </button>
          )}
          <button
            onClick={() => {
              change({ action: "", id: String(result.id) });
              reload();
            }}
          >
            View endpoint
          </button>
        </div>
      </div>
    );
  return (
    <form className="stack" onSubmit={submit}>
      {endpoint ? (
        <p className="error">
          Rotation immediately invalidates the current credential on {hostname}.
          Update Fibratus after rotating.
        </p>
      ) : (
        <>
          <label>
            Windows hostname
            <input
              required
              autoFocus
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="Full Windows DNS name, including primary suffix if present"
            />
          </label>
          <div className="inv-grid">
            <label>
              Host group
              <GroupSelect value={group} groups={groups} change={setGroup} />
            </label>
            <PolicySelect
              value={policy}
              policies={policies}
              change={setPolicy}
            />
          </div>
          <p className="inv-help">
            Stock sensors require manual deployment. For the optional native
            build, enable synchronization in Deployments after enrollment.
          </p>
          <label>
            Collection mode
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="detections">
                Detections · matched events only
              </option>
              <option value="raw">Raw telemetry · isolated labs only</option>
            </select>
          </label>
          {mode === "raw" && (
            <label className="row">
              <input type="checkbox" className="inv-check" required />I
              understand forward mode disables local rules and increases storage
              use.
            </label>
          )}
        </>
      )}
      <label>
        HTTPS address reachable from Windows
        <input
          type="url"
          required
          pattern="https://.+"
          placeholder="https://panoptic.example.org"
          value={origin}
          onChange={(e) => setOrigin(e.target.value)}
        />
      </label>
      {warning}
      <div className="actions">
        <button disabled={busy} className={endpoint ? "danger" : "primary"}>
          {endpoint ? "Rotate credential" : "Generate configuration"}
        </button>
      </div>
    </form>
  );
}

function EditEndpoint({
  e,
  groups,
  policies,
  close,
  reload,
}: {
  e: Endpoint;
  groups: Group[];
  policies: Policy[];
  close: () => void;
  reload: () => void;
}) {
  const [group, setGroup] = useState(String(e.group_id || ""));
  const [policy, setPolicy] = useState(String(e.policy_id || ""));
  const [tagList, setTagList] = useState(e.tags.join(", "));
  const [notes, setNotes] = useState(e.notes || "");
  const { run, busy, warning } = useMutation();
  const changes = {
    ...(numberOrNull(group) !== e.group_id && {
      group_id: numberOrNull(group),
    }),
    ...(numberOrNull(policy) !== e.policy_id && {
      policy_id: numberOrNull(policy),
    }),
    ...(tagList !== e.tags.join(", ") && { tags: tags(tagList) }),
    ...(notes !== (e.notes || "") && { notes }),
  };
  return (
    <form
      className="stack"
      onSubmit={(event) => {
        event.preventDefault();
        run(async () => {
          await api("/endpoints", "PATCH", {
            ids: [e.id],
            ...changes,
          });
          close();
          reload();
        });
      }}
    >
      <div className="inv-grid">
        <label>
          Host group
          <GroupSelect value={group} groups={groups} change={setGroup} />
        </label>
        <PolicySelect value={policy} policies={policies} change={setPolicy} />
        <label className="inv-wide">
          Tags, comma separated
          <input
            value={tagList}
            onChange={(event) => setTagList(event.target.value)}
          />
        </label>
        <label className="inv-wide">
          Administrative notes
          <textarea
            rows={3}
            value={notes}
            onChange={(event) => setNotes(event.target.value)}
          />
        </label>
      </div>
      {warning}
      <div className="actions">
        <button type="button" onClick={close}>
          Cancel
        </button>
        <button
          disabled={busy || !Object.keys(changes).length}
          className="primary"
        >
          Save changes
        </button>
      </div>
    </form>
  );
}

const recordKeys = [
  "q",
  "id",
  "since",
  "until",
  "process",
  "technique",
  "severity",
  "assignee",
  "category",
  "status",
  "offset",
  "limit",
];
function Device({
  parent,
  host,
  items,
  back,
}: {
  parent: Props;
  host: Host;
  items: Endpoint[];
  back: string;
}) {
  const { page, params, filters, go } = parent;
  const tab = hostTab(params);
  const endpoint = String(host.id);
  const { id, action, ...list } = filters;
  // Namespacing prevents record searches and pagination from replacing the inventory filters.
  const read = (scope: string) =>
    Object.fromEntries(
      recordKeys.map((key) => [key, params.get(scope + "_" + key) || ""]),
    );
  const scoped = (scope: string, values: Filters) =>
    Object.fromEntries(
      Object.entries(values).map(([key, value]) => [scope + "_" + key, value]),
    );
  const current = {
    ...list,
    id: endpoint,
    tab,
    ...scoped("detections", read("detections")),
    ...scoped("activity", read("activity")),
  };
  const link = (target: ReturnType<typeof hostTab>, neighbor?: number) =>
    "#" +
    page +
    "?" +
    query({
      ...current,
      id: neighbor ? String(neighbor) : endpoint,
      tab: target,
      activity_id: "",
      detections_id: "",
    });
  const select = (values: Filters) =>
    go(page, clean({ ...current, ...values }));
  const recordFilters = clean(read(tab));
  const change: Change = (values) => {
    const reset = !Object.keys(values).every(
      (key) => key === "id" || key === "offset",
    );
    select(scoped(tab, { ...(reset ? { offset: "" } : {}), ...values }));
  };
  const clear = () =>
    select(scoped(tab, Object.fromEntries(recordKeys.map((key) => [key, ""]))));
  return (
    <HostPage
      {...parent}
      host={host}
      items={items}
      back={back}
      link={link}
      edit={() => select({ action: "edit" })}
      rotate={() => select({ action: "rotate" })}
    >
      {tab === "overview" ? (
        <Recent
          parent={parent}
          endpoint={endpoint}
          open={(r) => select({ tab: "activity", activity_id: String(r.id) })}
        />
      ) : (
        (tab === "detections" || tab === "activity") && (
          <Records
            key={tab}
            {...parent}
            page={tab === "detections" ? "alerts" : "telemetry"}
            filters={{ ...recordFilters, endpoint_id: endpoint }}
            change={change}
            scopedClear={clear}
            go={(route, values) => {
              const target =
                route === "endpoints"
                  ? "overview"
                  : route === "endpoint-rules"
                    ? "rules"
                    : route === "telemetry"
                      ? "activity"
                      : route === "alerts"
                        ? "detections"
                        : null;
              if (
                target &&
                (values?.endpoint === endpoint ||
                  (route === "endpoints" && values?.id === endpoint))
              ) {
                location.hash = link(target);
              } else go(route, values);
            }}
          />
        )
      )}
    </HostPage>
  );
}

function Recent({
  parent,
  endpoint,
  open,
}: {
  parent: Props;
  endpoint: string;
  open: (item: RecordItem) => void;
}) {
  const result = useQuery<Results<RecordItem>>(
    "/telemetry?endpoint_id=" + endpoint + "&limit=5",
    parent.refresh,
  );
  if (!result.data) return result.fallback;
  if (!result.data.items.length)
    return (
      <Empty>
        No activity received yet. Check Sensor health for the latest service
        report.
      </Empty>
    );
  return <ActivityList items={result.data.items} go={parent.go} open={open} />;
}

function Timeline({
  parent,
  endpoint,
  refresh,
  limit = 60,
}: {
  parent: Props;
  endpoint: string;
  refresh: number;
  limit?: number;
}) {
  const suffix = "?" + query({ endpoint_id: endpoint, limit: String(limit) });
  const alerts = useQuery<Results<RecordItem>>("/alerts" + suffix, refresh);
  const events = useQuery<Results<RecordItem>>("/events" + suffix, refresh);
  if (!alerts.data) return alerts.fallback;
  if (!events.data) return events.fallback;
  const rows = [...alerts.data.items, ...events.data.items].sort((a, b) =>
    b.timestamp.localeCompare(a.timestamp),
  );
  return <ActivityList items={rows.slice(0, limit)} go={parent.go} />;
}
function ActivityList({
  items,
  go,
  open,
}: {
  items: RecordItem[];
  go: PageProps["go"];
  open?: (r: RecordItem) => void;
}) {
  if (!items.length)
    return <Empty>No activity available for this selection.</Empty>;
  return (
    <div className="inv-timeline">
      {items.map((r) => {
        const alert = r.category === "alert";
        return (
          <div key={r.id} className="inv-entry">
            {alert ? <ShieldAlert size={16} /> : <Activity size={16} />}
            <div>
              <div className="row">
                <button
                  className="inv-link inv-white"
                  onClick={() =>
                    open
                      ? open(r)
                      : go(alert ? "alerts" : "events", { id: String(r.id) })
                  }
                >
                  {r.name}
                </button>
                {alert && <Badge value={r.severity} />}
                <span className="muted small">{when(r.timestamp)}</span>
              </div>
              <p className="small muted">
                {[
                  !open && r.hostname,
                  r.parent && r.process
                    ? r.parent + " → " + r.process
                    : r.process,
                  r.username,
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </p>
            </div>
          </div>
        );
      })}
    </div>
  );
}

const categories = [
  "process",
  "network",
  "file",
  "registry",
  "memory",
  "thread",
  "module",
  "handle",
  "driver",
  "object",
  "threadpool",
  "other",
  "unknown",
];
type Saved = { name: string; filters: Filters };
function Records(parent: Props & { scopedClear?: () => void }) {
  const scoped = !!parent.scopedClear;
  const { page, user, demo, go, change, filters, refresh, reload, triage } =
    parent;
  const { id, action, view, ...params } = filters;
  const workspace = page === "workspace",
    telemetry = page === "telemetry",
    alerts = page === "alerts";
  const limit = workspace ? "100" : "25";
  const suffix = query({ limit, ...params });
  const path =
    (telemetry ? "/telemetry?" : alerts ? "/alerts?" : "/events?") + suffix;
  const records = useQuery<Results<RecordItem>>(path, refresh);
  const detections = useQuery<Results<RecordItem>>(
    workspace ? "/alerts?" + suffix : "",
    refresh,
  );
  const detail = useQuery<RecordItem>(
    id && /^\d+$/.test(id) ? "/events/" + id : "",
    refresh,
  );
  const endpoints = useQuery<Results<Endpoint>>(
    scoped ? "" : "/endpoints?limit=500&sort=hostname&order=asc",
    refresh,
  );
  const users = useQuery<
    Results<{ username: string; disabled: boolean; role: string }>
  >(triage ? "/users" : "", refresh);
  const analysts =
    users.data?.items
      .filter((u) => !u.disabled && ["admin", "analyst"].includes(u.role))
      .map((u) => u.username) || [];
  const { selected, clear, box, all } = useSelection(path);
  const [status, setStatus] = useState("");
  const { busy, warning, run } = useMutation();
  const items = records.data?.items || [];
  const combined = workspace
    ? [...items, ...(detections.data?.items || [])].sort((a, b) =>
        b.timestamp.localeCompare(a.timestamp),
      )
    : items;
  const key = "panoptic.searches." + demo + "." + user.username + "." + page;
  const [saved, setSaved] = useState<Saved[]>(() => {
    try {
      return JSON.parse(localStorage.getItem(key) || "[]");
    } catch {
      return [];
    }
  });
  const [saveName, setSaveName] = useState("");
  function persist(values: Saved[]) {
    localStorage.setItem(key, JSON.stringify(values));
    setSaved(values);
  }
  const [showMore, setShowMore] = useState(false);
  const chips = Object.entries(params).filter(
    ([k]) =>
      !["limit", "offset"].includes(k) && !(scoped && k === "endpoint_id"),
  );
  const title = telemetry
    ? "Telemetry"
    : workspace
      ? "Investigation workspace"
      : alerts
        ? "Detection feed"
        : "Event explorer";
  const subtitle = telemetry
    ? "Detections and raw events stored in Panoptic. Open a record to inspect its source JSON."
    : workspace
      ? "Correlate records by host and process. The latest 100 records from each dataset are ordered by event time."
      : alerts
        ? "Review matched events, assign ownership and track triage."
        : "Search retained telemetry, inspect source JSON and pivot to related activity.";
  const exportPage = (
    <button
      disabled={!combined.length}
      onClick={() =>
        download(page + ".json", JSON.stringify(combined, null, 2))
      }
    >
      <Download size={15} />
      Export page
    </button>
  );
  return (
    <>
      {!scoped && (
        <Header title={title} subtitle={subtitle}>
          <button className="icon" aria-label="Refresh" onClick={reload}>
            <RefreshCw size={16} />
          </button>
          <button onClick={() => change({ action: "save" })}>
            <Bookmark size={15} />
            Saved searches
          </button>
          {exportPage}
        </Header>
      )}
      <section className="panel">
        <div className="stack inv-tools">
          {telemetry && !scoped && (
            <div className="toolbar">
              <div>
                <strong>Local HTTP receiver</strong>
                <p className="muted">
                  Detection mode sends rule matches. Raw forwarding sends events
                  and turns off local detection. No Elastic integration is
                  needed.
                </p>
              </div>
              <button onClick={() => go("sensors")}>Sensor health</button>
            </div>
          )}
          <div className="row">
            <SearchBar
              value={params.q || ""}
              search={(q) => change({ q })}
              placeholder="Search names, processes, indicators…"
            />
            {!scoped && (
              <Filter
                name="Endpoints"
                value={params.endpoint_id || ""}
                change={(endpoint_id) => change({ endpoint_id })}
                options={(endpoints.data?.items || []).map((e) => [
                  String(e.id),
                  e.hostname,
                ])}
              />
            )}
            {alerts ? (
              <>
                <Filter
                  name="Severities"
                  value={params.severity || ""}
                  options={severities}
                  change={(severity) => change({ severity })}
                />
                <Filter
                  name="Statuses"
                  value={params.status || ""}
                  options={statuses}
                  change={(status) => change({ status })}
                />
              </>
            ) : (
              !workspace && (
                <Filter
                  name="Categories"
                  value={params.category || ""}
                  options={telemetry ? ["alert", ...categories] : categories}
                  change={(category) => change({ category })}
                />
              )
            )}
            <button
              aria-expanded={showMore}
              onClick={() => setShowMore(!showMore)}
            >
              <ListFilter size={16} />
              Filters
            </button>
            {scoped && exportPage}
          </div>
          {showMore && (
            <form
              key={suffix}
              className="row"
              onSubmit={(e) => {
                e.preventDefault();
                const values = Object.fromEntries(
                  new FormData(e.currentTarget),
                ) as Filters;
                change({
                  ...values,
                  since: iso(values.since),
                  until: iso(values.until),
                });
              }}
            >
              <label>
                From (local)
                <input
                  name="since"
                  type="datetime-local"
                  defaultValue={local(params.since)}
                />
              </label>
              <label>
                Until (local)
                <input
                  name="until"
                  type="datetime-local"
                  defaultValue={local(params.until)}
                />
              </label>
              <label>
                Process
                <input
                  name="process"
                  placeholder="Process name"
                  defaultValue={params.process}
                />
              </label>
              {alerts && (
                <>
                  <label>
                    Technique
                    <input
                      name="technique"
                      placeholder="T1059.001"
                      defaultValue={params.technique}
                    />
                  </label>
                  <label>
                    Assigned to
                    <input name="assignee" defaultValue={params.assignee} />
                  </label>
                </>
              )}
              <button className="primary" style={{ alignSelf: "flex-end" }}>
                Apply
              </button>
            </form>
          )}
          {!!chips.length && (
            <div className="inv-chips">
              {chips.map(([k, v]) => (
                <button key={k} onClick={() => change({ [k]: "" })}>
                  {k === "endpoint_id" ? "Endpoint" : k} ·{" "}
                  {k === "endpoint_id"
                    ? endpoints.data?.items.find((e) => String(e.id) === v)
                        ?.hostname || v
                    : ["since", "until"].includes(k)
                      ? when(v)
                      : v}
                  <X size={13} />
                </button>
              ))}
              <button
                className="ghost"
                onClick={parent.scopedClear ?? (() => go(page))}
              >
                Clear all
              </button>
            </div>
          )}
        </div>
        {!!selected.length && (
          <div className="row inv-bulk">
            <strong>{selected.length} selected</strong>
            <Filter
              name="Statuses"
              value={status}
              options={statuses}
              change={setStatus}
            />
            <button
              disabled={!status || busy}
              onClick={() =>
                run(async () => {
                  await api("/alerts", "PATCH", { ids: selected, status });
                  clear();
                  reload();
                })
              }
            >
              Update status
            </button>
            <button onClick={clear}>Cancel</button>
            {warning}
          </div>
        )}
        {!records.data ? (
          records.fallback
        ) : workspace ? (
          !detections.data ? (
            detections.fallback
          ) : (
            <div className="pad stack">
              <div className="toolbar">
                <h2>{combined.length} records</h2>
                <div className="row">
                  <button
                    className={view === "tree" ? "" : "primary"}
                    onClick={() => change({ view: "" })}
                  >
                    <Clock3 size={15} />
                    Timeline
                  </button>
                  <button
                    className={view === "tree" ? "primary" : ""}
                    onClick={() => change({ view: "tree" })}
                  >
                    <GitBranch size={15} />
                    Process tree
                  </button>
                </div>
              </div>
              {view === "tree" ? (
                <ProcessTree items={combined} go={go} />
              ) : (
                <ActivityList items={combined} go={go} />
              )}
            </div>
          )
        ) : (
          <>
            {!items.length ? (
              <Empty>
                {chips.length
                  ? "No matches. Try a wider time range or fewer filters."
                  : telemetry
                    ? "Waiting for the first batch. Check Sensor health and verify that a rule has matched."
                    : alerts
                      ? "No detections received. Check the sensor setup and rule activity."
                      : "No raw events received. Detection mode sends matches to the detection feed."}
              </Empty>
            ) : (
              <div className="table-wrap">
                <table className="inv-table">
                  <thead>
                    <tr>
                      {alerts && triage && <th>{all(items)}</th>}
                      <th>Time</th>
                      {alerts && <th>Severity</th>}
                      <th>{alerts ? "Detection" : "Event"}</th>
                      {!alerts && <th>Category</th>}
                      {!scoped && <th>Endpoint</th>}
                      {alerts && (
                        <>
                          <th>Status</th>
                          <th>Analyst</th>
                        </>
                      )}
                      <th>Process</th>
                      <th>User</th>
                      {alerts && <th>Technique</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {items.map((r) => (
                      <tr
                        key={r.id}
                        className="clickable"
                        onClick={() => change({ id: String(r.id) })}
                      >
                        {alerts && triage && <td>{box(r)}</td>}
                        <td className="muted" title={r.timestamp}>
                          {when(r.timestamp)}
                        </td>
                        {alerts && (
                          <td>
                            <Badge value={r.severity} />
                          </td>
                        )}
                        <td>
                          <button
                            className="inv-link inv-white inv-cut"
                            title={r.name}
                          >
                            {r.name}
                          </button>
                        </td>
                        {!alerts && (
                          <td>
                            <Badge value={r.category} />
                          </td>
                        )}
                        {!scoped && (
                          <td>
                            <button
                              className="inv-link"
                              onClick={(e) => {
                                e.stopPropagation();
                                go("endpoints", { id: String(r.endpoint_id) });
                              }}
                            >
                              {r.hostname}
                            </button>
                          </td>
                        )}
                        {alerts && (
                          <>
                            <td>
                              <Badge value={r.status} />
                            </td>
                            <td>{r.assignee || "Unassigned"}</td>
                          </>
                        )}
                        <td>
                          {r.process ? (
                            <button
                              className="inv-link"
                              onClick={(e) => {
                                e.stopPropagation();
                                change({ process: r.process });
                              }}
                            >
                              {r.process}
                            </button>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td>{r.username || "—"}</td>
                        {alerts && (
                          <td className="mono">{r.technique || "—"}</td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <Pager
              total={records.data.total}
              filters={params}
              change={change}
            />
          </>
        )}
      </section>
      {action === "save" && (
        <Modal title="Saved searches" onClose={() => change({ action: "" })}>
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => {
                const name = saveName.trim();
                if (!name || saved.some((s) => s.name === name))
                  throw Error("Enter a new search name.");
                persist([
                  { name, filters: { ...params, offset: "", view } },
                  ...saved,
                ]);
                setSaveName("");
              });
            }}
          >
            <p className="inv-help">
              Names and filters stay in this browser after sign-out. Avoid
              saving sensitive searches on shared computers.
            </p>
            <label>
              Name this search
              <input
                required
                value={saveName}
                maxLength={80}
                onChange={(e) => setSaveName(e.target.value)}
              />
            </label>
            <button disabled={busy}>Save current search</button>
            {warning}
            {saved.map((s) => (
              <div className="toolbar" key={s.name}>
                <button
                  className="inv-link"
                  type="button"
                  onClick={() => go(page, clean(s.filters))}
                >
                  {s.name}
                </button>
                <button
                  type="button"
                  aria-label={"Remove " + s.name}
                  onClick={() =>
                    run(async () => persist(saved.filter((x) => x !== s)))
                  }
                >
                  <Trash2 size={15} />
                </button>
              </div>
            ))}
          </form>
        </Modal>
      )}
      {id && (
        <Modal
          title={
            (alerts || detail.data?.category === "alert"
              ? "Detection"
              : "Event") +
            " #" +
            id
          }
          width={860}
          onClose={() => change({ id: "" })}
        >
          {!detail.data ? (
            detail.fallback
          ) : scoped &&
            (String(detail.data.endpoint_id) !== params.endpoint_id ||
              (alerts && detail.data.category !== "alert")) ? (
            <Empty>This record is outside the selected view.</Empty>
          ) : (
            <RecordDetails
              key={detail.data.id}
              r={detail.data}
              parent={parent}
              analysts={analysts}
            />
          )}
        </Modal>
      )}
    </>
  );
}

function ProcessTree({
  items,
  go,
}: {
  items: RecordItem[];
  go: PageProps["go"];
}) {
  // PID reuse and partial captures make this a best-effort projection, scoped per host.
  type Node = {
    name: string;
    pid: number | null;
    children: Set<string>;
    events: RecordItem[];
  };
  const trees = useMemo(() => {
    const hosts = new Map<
      number,
      { name: string; nodes: Map<string, Node>; parents: Map<string, string> }
    >();
    for (const r of items) {
      if (!r.process) continue;
      if (!hosts.has(r.endpoint_id))
        hosts.set(r.endpoint_id, {
          name: r.hostname,
          nodes: new Map(),
          parents: new Map(),
        });
      const { nodes, parents } = hosts.get(r.endpoint_id)!;
      function add(name: string, pid: number | null) {
        const key = JSON.stringify([pid, name.toLowerCase()]);
        if (!nodes.has(key))
          nodes.set(key, { name, pid, children: new Set(), events: [] });
        return key;
      }
      const child = add(r.process, r.pid);
      nodes.get(child)!.events.push(r);
      if (r.parent && !parents.has(child)) {
        const parent = add(r.parent, r.ppid);
        // Reject loops, even if a malformed event reports a process as its own ancestor.
        let ancestor: string | undefined = parent;
        while (ancestor && ancestor !== child) ancestor = parents.get(ancestor);
        if (!ancestor) {
          nodes.get(parent)!.children.add(child);
          parents.set(child, parent);
        }
      }
    }
    return [...hosts];
  }, [items]);
  if (!trees.length)
    return <Empty>No process names reported in these records.</Empty>;
  return (
    <>
      <p className="inv-help">
        Inferred from process and parent names and IDs in this selection. Reused
        or missing IDs may group distinct processes. Select a process to review
        activity with that name on the host.
      </p>
      {trees.map(([host, { name, nodes, parents }]) => {
        function draw(key: string): ReactNode {
          const node = nodes.get(key)!;
          return (
            <li key={key}>
              <button
                className="inv-link"
                onClick={() =>
                  go("workspace", {
                    endpoint: String(host),
                    process: node.name,
                  })
                }
              >
                {node.name}
              </button>
              <span className="muted small mono">
                {" "}
                {node.pid == null ? "PID unknown" : "PID " + node.pid}{" "}
              </span>
              {node.events.length > 0 && (
                <button
                  className="inv-link small"
                  onClick={() =>
                    go(
                      node.events[0].category === "alert" ? "alerts" : "events",
                      { id: String(node.events[0].id) },
                    )
                  }
                >
                  Latest record <ArrowRight size={12} />
                </button>
              )}
              {!!node.children.size && <ul>{[...node.children].map(draw)}</ul>}
            </li>
          );
        }
        return (
          <section key={host} className="panel pad">
            <h3>{name}</h3>
            <div className="inv-tree">
              <ul>
                {[...nodes.keys()].filter((k) => !parents.has(k)).map(draw)}
              </ul>
            </div>
          </section>
        );
      })}
    </>
  );
}

function RecordDetails({
  r,
  parent,
  analysts,
}: {
  r: RecordItem;
  parent: Props;
  analysts: string[];
}) {
  const { go, reload, triage, refresh } = parent;
  const alert = r.category === "alert";
  const endpoint = String(r.endpoint_id);
  const [status, setStatus] = useState(r.status);
  const [assignee, setAssignee] = useState(r.assignee || "");
  const [tagList, setTagList] = useState(r.tags.join(", "));
  const [comment, setComment] = useState("");
  const { run, warning, busy } = useMutation();
  const pivot = (process: string) =>
    process ? (
      <button
        className="inv-link"
        onClick={() => go("workspace", { endpoint, process })}
      >
        {process}
      </button>
    ) : null;
  return (
    <div className="stack">
      <div className="row">
        <Badge value={alert ? r.severity : r.category} />
        <h2 style={{ overflowWrap: "anywhere" }}>{r.name}</h2>
        {alert && <Badge value={r.status} />}
      </div>
      <Fields
        values={{
          "Event time": when(r.timestamp),
          Received: when(r.received),
          Host: (
            <button
              className="inv-link"
              onClick={() => go("endpoints", { id: endpoint })}
            >
              {r.hostname}
            </button>
          ),
          User: r.username,
          Process: pivot(r.process),
          PID: r.pid,
          Parent: pivot(r.parent),
          "Parent PID": r.ppid,
          ...(alert
            ? {
                Tactic: r.tactic,
                Technique: r.technique ? (
                  <button
                    className="inv-link"
                    onClick={() => go("alerts", { technique: r.technique })}
                  >
                    {r.technique}
                  </button>
                ) : null,
                "Reported action": r.action,
                Analyst: r.assignee || "Unassigned",
                Tags: r.tags.join(", ") || "None",
              }
            : {}),
          ...(r.command_line
            ? { "Command line": <code>{r.command_line}</code> }
            : {}),
        }}
      />
      <div className="row">
        {triage && (
          <button
            onClick={() =>
              go("investigations", { endpoint, event: String(r.id) })
            }
          >
            Start session
          </button>
        )}
        <button onClick={() => go("workspace", { endpoint, view: "tree" })}>
          <GitBranch size={15} />
          Process tree
        </button>
        <button onClick={() => go("endpoint-rules", { endpoint })}>
          Endpoint rules
        </button>
        <button onClick={() => go("telemetry", { endpoint })}>Telemetry</button>
        <button onClick={() => go("live", { endpoint })}>Live activity</button>
        <button onClick={() => go("alerts", { endpoint })}>
          Host detections
        </button>
        <button onClick={() => go("events", { endpoint })}>Host events</button>
        <button
          onClick={() =>
            download("record-" + r.id + ".json", JSON.stringify(r, null, 2))
          }
        >
          <Download size={15} />
          Export JSON
        </button>
      </div>
      {alert && triage && (
        <form
          className="panel pad stack"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              await api("/alerts", "PATCH", {
                ids: [r.id],
                status,
                assignee,
                tags: tags(tagList),
              });
              reload();
            });
          }}
        >
          <h3>Triage</h3>
          <div className="inv-grid">
            <label>
              Status
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value)}
              >
                {statuses.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
            <label>
              Assigned analyst
              <select
                value={assignee}
                onChange={(e) => setAssignee(e.target.value)}
              >
                <option value="">Unassigned</option>
                {[...new Set([...analysts, r.assignee])]
                  .filter(Boolean)
                  .map((a) => (
                    <option key={a}>{a}</option>
                  ))}
              </select>
            </label>
            <label className="inv-wide">
              Tags, comma separated
              <input
                value={tagList}
                onChange={(e) => setTagList(e.target.value)}
              />
            </label>
          </div>
          <div className="actions">
            <button className="primary" disabled={busy}>
              Save triage
            </button>
          </div>
        </form>
      )}
      {warning}
      <section className="stack">
        <h3>Investigation notes · {r.comments?.length || 0}</h3>
        {!!r.comments?.length && (
          <div className="inv-timeline">
            {r.comments.map((note, i) => (
              <div key={i} className="inv-entry">
                <Clock3 size={14} />
                <div>
                  <strong>{note.username}</strong>{" "}
                  <span className="muted small">{when(note.timestamp)}</span>
                  <p>{note.body}</p>
                </div>
              </div>
            ))}
          </div>
        )}
        {triage && (
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              run(async () => {
                await api("/events/" + r.id + "/comments", "POST", {
                  body: comment.trim(),
                });
                reload();
              });
            }}
          >
            <textarea
              rows={2}
              aria-label="Investigation note"
              placeholder="Add context for other analysts…"
              required
              value={comment}
              onChange={(e) => setComment(e.target.value)}
            />
            <div className="actions">
              <button disabled={busy || !comment.trim()}>Add note</button>
            </div>
          </form>
        )}
      </section>
      <details className="panel pad">
        <summary>Original JSON</summary>
        {r.raw ? (
          <pre className="inv-code">{JSON.stringify(r.raw, null, 2)}</pre>
        ) : (
          <p className="inv-help">
            The original payload is no longer retained.
          </p>
        )}
      </details>
      <h3>Latest activity on {r.hostname}</h3>
      <Timeline
        parent={parent}
        endpoint={endpoint}
        refresh={refresh}
        limit={5}
      />
    </div>
  );
}
