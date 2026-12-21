import { useEffect, useState } from "react";
import { RefreshCw, LockKeyhole } from "lucide-react";
import { api, Header, Loading, Modal, Empty, when, type PageProps } from "./ui";
import "./endpointRules.css";

type Rule = {
  uid: string;
  name: string;
  source: "Built-in" | "Custom";
  description: string;
  technique: string;
  severity: string;
  file?: string;
  reason: string;
  revision: number | null;
  pinned: number | null;
  override: boolean | null;
  desired: number;
  observed: number;
  pending: number;
};
type Sensor = {
  id: number;
  hostname: string;
  status: string | null;
  checked: string | null;
  managed: boolean | null;
  known: boolean;
  pending: number;
  error: string | null;
  service: string | null;
};
type Report = { items: Rule[]; sensors: Sensor[] };
type Option = { id: number; name: string };
type Change = { rule: Rule; enabled: boolean | null };

export default function EndpointRules({
  user,
  params,
  go,
  demo,
  deviceMode,
}: PageProps & { deviceMode?: string }) {
  const embedded = !!deviceMode;
  const group = params.get("group"),
    host = params.get("endpoint");
  const scope = group ? "group" : "host",
    target = Number(group || host) || 0;
  const [options, setOptions] = useState<{ hosts: Option[]; groups: Option[] }>(
    { hosts: [], groups: [] },
  );
  const [report, setReport] = useState<Report>();
  const [filter, setFilter] = useState("All rules");
  const [search, setSearch] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState("");
  const [change, setChange] = useState<Change>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const admin = user.role === "admin";
  const choose = (key: string) => {
    const [kind, id] = key.split("/");
    setReport(undefined);
    setMessage("");
    go("endpoint-rules", id ? { [kind]: id } : {});
  };
  useEffect(() => {
    let live = true;
    setError("");
    setChange(undefined);
    Promise.all([
      embedded ? { items: [] } : api("/groups"),
      embedded
        ? { items: [] }
        : api("/endpoints?limit=500&sort=hostname&order=asc"),
      api("/endpoint-rules?scope=" + scope + "&target=" + target),
    ])
      .then(([g, h, r]) => {
        if (live) {
          setOptions({
            groups: g.items,
            hosts: h.items.map((e: { id: number; hostname: string }) => ({
              id: e.id,
              name: e.hostname,
            })),
          });
          setReport(r);
        }
      })
      .catch((e) => {
        if (live) setError(e.message);
      });
    return () => {
      live = false;
    };
  }, [scope, target, refresh, embedded]);
  const sensors = report?.sensors || [],
    known = sensors.filter((s) => s.known).length,
    managed = sensors.filter((s) => s.managed).length;
  const label = group
    ? options.groups.find((g) => g.id === target)?.name
    : sensors[0]?.hostname;
  const items = report?.items || [];
  const matches = items.filter((r) => {
    if (
      (filter === "Pending" && !r.pending) ||
      (filter === "Overrides" && r.override === null) ||
      (filter === "Reported on" && !r.observed)
    )
      return false;
    if ((filter === "Built-in" || filter === "Custom") && r.source !== filter)
      return false;
    return [r.name, r.uid, r.description, r.technique, r.file, r.severity]
      .join(" ")
      .toLowerCase()
      .includes(search.trim().toLowerCase());
  });
  const submit = async () => {
    if (!change || busy) return;
    setBusy(true);
    setError("");
    try {
      await api("/endpoint-rules", "POST", {
        scope,
        target,
        uid: change.rule.uid,
        revision: change.rule.revision,
        enabled: change.enabled,
      });
      setMessage(
        "Saved for " +
          label +
          ". Managed sensors apply changes at their next check-in.",
      );
      setChange(undefined);
      setRefresh((n) => n + 1);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      {!embedded && (
        <Header
          title="Endpoint rules"
          subtitle="Review Fibratus 3.1.1 defaults and published custom IOAs by host or group."
        >
          <button
            aria-label="Refresh rules"
            onClick={() => setRefresh((n) => n + 1)}
          >
            <RefreshCw size={15} />
          </button>
          <button onClick={() => go("rules")}>Custom rule library</button>
          {host && (
            <button onClick={() => go("telemetry", { endpoint: host })}>
              Telemetry
            </button>
          )}
        </Header>
      )}
      <div className="stack scoped">
        <section className="panel pad stack">
          <div className="toolbar">
            {!embedded && (
              <label>
                Target
                <select
                  value={
                    group ? "group/" + group : host ? "endpoint/" + host : ""
                  }
                  onChange={(e) => choose(e.target.value)}
                >
                  <option value="">Browse catalog</option>
                  <optgroup label="Host groups">
                    {options.groups.map((g) => (
                      <option value={"group/" + g.id} key={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Endpoints">
                    {options.hosts.map((h) => (
                      <option value={"endpoint/" + h.id} key={h.id}>
                        {h.name}
                      </option>
                    ))}
                    {host &&
                      label &&
                      !options.hosts.some((h) => h.id === target) && (
                        <option value={"endpoint/" + host}>{label}</option>
                      )}
                  </optgroup>
                </select>
              </label>
            )}
            <div className="row scope-stats">
              <span>
                <strong>
                  {items.filter((r) => r.source === "Built-in").length}
                </strong>{" "}
                Built-in
              </span>
              <span>
                <strong>
                  {items.filter((r) => r.source === "Custom").length}
                </strong>{" "}
                Published custom
              </span>
              {target > 0 && (
                <>
                  <span>
                    <strong>
                      {embedded
                        ? known
                          ? items.filter((r) => r.observed).length
                          : "—"
                        : known + "/" + sensors.length}
                    </strong>{" "}
                    {embedded ? "Reported on" : "Reported"}
                  </span>
                  <span>
                    <strong>
                      {embedded && !known
                        ? "—"
                        : items.filter((r) => r.pending).length}
                    </strong>{" "}
                    Pending rules
                  </span>
                </>
              )}
            </div>
            {embedded && (
              <button onClick={() => go("rules")}>Custom rule library</button>
            )}
          </div>
          {!target ? (
            <p className="muted">
              Choose a target to compare desired settings with reported
              configuration. Built-in rules default to on. Rules with response
              actions are read-only.
            </p>
          ) : (
            <>
              <div className="toolbar">
                <div>
                  {embedded ? (
                    <strong>
                      {known
                        ? "Last inventory · " + when(sensors[0].checked)
                        : "No rule inventory received"}
                    </strong>
                  ) : (
                    <>
                      <strong>{label}</strong> · {managed} managed ·{" "}
                      {sensors.length - known} without inventory
                    </>
                  )}
                  <p className="muted">
                    Host overrides take priority over group settings. Reported
                    settings reflect the last configuration on disk. Runtime
                    execution is unverified.
                  </p>
                </div>
                <a href="/guide/ENROLLMENT.md" target="_blank" rel="noreferrer">
                  Setup guide ↗
                </a>
              </div>
              {embedded && sensors[0]?.error && (
                <p className="error">Check failed · {sensors[0].error}</p>
              )}
              {!embedded && sensors.length > 0 && (
                <details open={scope === "host"}>
                  <summary>Service and rule reports</summary>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Endpoint</th>
                          <th>Last check-in</th>
                          <th>Service</th>
                          <th>Rule delivery</th>
                        </tr>
                      </thead>
                      <tbody>
                        {sensors.map((s) => (
                          <tr key={s.id}>
                            <td>
                              <a href={"#endpoints?id=" + s.id}>{s.hostname}</a>
                            </td>
                            <td>{when(s.checked)}</td>
                            <td>{s.service || "Unreported"}</td>
                            <td>
                              {s.error
                                ? "Check failed · " + s.error
                                : !s.status && !s.checked
                                  ? "Manual enrollment"
                                  : !s.known
                                    ? "Awaiting inventory"
                                    : !s.managed
                                      ? "Inventory only"
                                      : s.pending
                                        ? s.pending + " pending"
                                        : "Configuration matches"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </details>
              )}
              {deviceMode === "raw" ? (
                <p className="muted">
                  Raw forwarding disables local detection. These desired
                  settings cannot take effect in raw mode.
                </p>
              ) : (
                !managed && (
                  <p className="muted">
                    Changes wait for managed check-in. Choose managed rules
                    during enrollment or adopt an existing detection host.
                  </p>
                )
              )}
            </>
          )}
        </section>
        {message && <p role="status">{message}</p>}
        {error && !change && <div className="error">{error}</div>}
        {!report ? (
          !error && <Loading />
        ) : (
          <section className="panel">
            <div className="toolbar pad">
              <input
                type="search"
                placeholder="Search name, technique or ID"
                aria-label="Find rule"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <div className="row">
                <span className="muted">
                  {matches.length} {matches.length === 1 ? "rule" : "rules"}
                </span>
                <select
                  aria-label="Rule filter"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                >
                  {[
                    "All rules",
                    "Built-in",
                    "Custom",
                    "Overrides",
                    "Reported on",
                    "Pending",
                  ].map((f) => (
                    <option key={f}>{f}</option>
                  ))}
                </select>
              </div>
            </div>
            {!matches.length ? (
              <Empty>
                No rules match this view.{" "}
                <button
                  className="ghost"
                  onClick={() => {
                    setFilter("All rules");
                    setSearch("");
                  }}
                >
                  Clear filters
                </button>
              </Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Detection</th>
                      <th>Source</th>
                      <th>{embedded ? "Desired" : "Desired on"}</th>
                      <th>{embedded ? "Reported" : "Reported on"}</th>
                      <th>{embedded ? "Host setting" : "Scope setting"}</th>
                      {admin && target > 0 && <th>Change</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {matches.map((r) => {
                      const built = r.source === "Built-in";
                      return (
                        <tr key={r.uid}>
                          <td className="rule-name">
                            <details>
                              <summary>{r.name}</summary>
                              <p>{r.description}</p>
                              <code>{r.file || r.uid}</code>
                              {r.reason && <p>{r.reason}</p>}
                            </details>
                            <small>
                              {r.technique || "Unmapped"} · {r.severity}
                            </small>
                          </td>
                          <td>
                            {r.source}
                            {r.revision ? " v" + r.revision : ""}
                          </td>
                          <td>
                            {embedded
                              ? r.desired
                                ? "On"
                                : "Off"
                              : sensors.length
                                ? r.desired + "/" + sensors.length
                                : built
                                  ? "On by default"
                                  : "By assignment"}
                          </td>
                          <td>
                            {!known
                              ? "Unknown"
                              : embedded
                                ? r.observed
                                  ? "On"
                                  : "Off"
                                : r.observed + "/" + known}
                            {r.pending > 0 && (
                              <div className="pending">
                                {embedded ? "Pending" : r.pending + " pending"}
                              </div>
                            )}
                          </td>
                          <td>
                            {r.override === null
                              ? target
                                ? "Inherited"
                                : "—"
                              : r.override
                                ? "On" + (r.pinned ? " · v" + r.pinned : "")
                                : "Off"}
                          </td>
                          {admin && target > 0 && (
                            <td>
                              {built && r.reason ? (
                                <span className="row muted">
                                  <LockKeyhole size={13} />
                                  Response action
                                </span>
                              ) : (
                                <div className="row">
                                  <button
                                    disabled={
                                      !!r.reason ||
                                      (r.override === true &&
                                        r.revision === r.pinned)
                                    }
                                    title={r.reason}
                                    onClick={() =>
                                      setChange({ rule: r, enabled: true })
                                    }
                                  >
                                    Enable{r.revision ? " v" + r.revision : ""}
                                  </button>
                                  <button
                                    disabled={r.override === false}
                                    onClick={() =>
                                      setChange({ rule: r, enabled: false })
                                    }
                                  >
                                    Disable
                                  </button>
                                  {r.override !== null && (
                                    <button
                                      onClick={() =>
                                        setChange({ rule: r, enabled: null })
                                      }
                                    >
                                      Inherit
                                    </button>
                                  )}
                                </div>
                              )}
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}
      </div>
      {change && (
        <Modal
          title="Review rule change"
          onClose={() => {
            if (!busy) {
              setChange(undefined);
              setError("");
            }
          }}
        >
          <div className="stack">
            <h3>{change.rule.name}</h3>
            <p>
              {change.enabled === null
                ? "Restore inheritance for"
                : change.enabled
                  ? "Enable" +
                    (change.rule.revision ? " v" + change.rule.revision : "") +
                    " for"
                  : "Disable for"}{" "}
              <strong>{label}</strong>
              {group
                ? " including future members unless a host overrides this setting"
                : ""}
              .
            </p>
            <p>
              {sensors.length} current endpoints · {managed} managed at last
              report.{" "}
              {demo
                ? "This is a demo."
                : "Managed hosts validate the plan and restart Fibratus on a change. This briefly interrupts monitoring."}
            </p>
            {error && <p className="error">{error}</p>}
            <button className="primary" disabled={busy} onClick={submit}>
              Save rule change
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
