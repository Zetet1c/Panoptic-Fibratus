import { useEffect, useMemo, useState, useRef } from "react";
import {
  Check,
  Copy,
  Download,
  FileCode2,
  Plus,
  Upload,
  Layers3,
  ArrowRight,
} from "lucide-react";
import Prism from "prismjs";
import "prismjs/components/prism-yaml";
import { stringify } from "yaml";
import {
  api,
  type PageProps,
  Header,
  Modal,
  Badge,
  Empty,
  Loading,
  when,
  download,
} from "./ui";
import "./rules.css";

type Head = {
  id: number;
  name: string;
  draft_name: string;
  description: string;
  version: number;
  published_version: number | null;
  created: string;
  author: string;
};
type Mapping = {
  severity: string;
  tactic: string;
  technique: string;
  enabled: boolean;
  tags: string[];
};
type Rule = Head & Mapping & { approved: Mapping | null };
type Pins = Record<number, number>;
type Policy = Head & { rules: Pins; approved: Pins | null };
type Group = { id: number; name: string; policy_id: number | null };
type Catalog = { rules: Rule[]; policies: Policy[]; groups: Group[] };
type Snapshot = {
  source: string;
  document: Record<string, any>;
  history: {
    version: number;
    published: number;
    created: string;
    author: string;
  }[];
};

function uuid() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  return Array.from(
    bytes,
    (b, i) =>
      ([4, 6, 8, 10].includes(i) ? "-" : "") + b.toString(16).padStart(2, "0"),
  ).join("");
}
const example = () => `name: Notepad process created
id: ${uuid()}
version: 1.0.0
description: Benign test for the local alert pipeline
severity: low
enabled: true
tags: [test]
labels:
  severity: low
condition: evt.name = 'CreateProcess' and ps.name ~= 'notepad.exe'
min-engine-version: 3.1.1
`;

// Prism tokens are rendered as plain React text, never as trusted HTML.
function Highlight({ source }: { source: string }) {
  const tokens = useMemo(
    () => Prism.tokenize(source, Prism.languages.yaml),
    [source],
  );
  function paint(
    t: string | Prism.Token | Array<string | Prism.Token>,
    key = 0,
  ): React.ReactNode {
    if (typeof t === "string") return t;
    if (Array.isArray(t)) return t.map(paint);
    return (
      <span key={key} className={"token " + t.type}>
        {paint(t.content)}
      </span>
    );
  }
  return <pre className="ru-highlight">{paint(tokens)}</pre>;
}

function Editor({
  catalog,
  selected,
  close,
  page,
  user,
  go,
}: {
  catalog: Catalog;
  selected: Head | null;
  close: (reload?: boolean) => void;
} & PageProps) {
  const rule = page === "rules",
    noun = rule ? "rule" : "policy",
    write = ["admin", "engineer"].includes(user.role);
  const [item, setItem] = useState(selected);
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [latest, setLatest] = useState("");
  const [error, setError] = useState(""),
    [notice, setNotice] = useState("");
  const [source, setSource] = useState(() => (selected ? "" : example()));
  const [name, setName] = useState(""),
    [description, setDescription] = useState("");
  const [pins, setPins] = useState<Pins>({}),
    [filter, setFilter] = useState("");
  const [version, setVersion] = useState<number | undefined>(selected?.version);
  const [working, setWorking] = useState(false);
  const [preview, setPreview] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const previous = !!item && version !== item.version;
  useEffect(() => {
    if (!item) return;
    let active = true;
    setError("");
    setNotice("");
    setSnapshot(undefined);
    api<Snapshot>("/" + page + "/" + item.id + "?version=" + version)
      .then((data) => {
        if (!active) return;
        setSnapshot(data);
        if (version === item.version) setLatest(data.source);
        setSource(data.source);
        setName(data.document.name);
        setDescription(data.document.description || "");
        setPins(data.document.rules || {});
      })
      .catch((e) => active && setError(e.message));
    return () => {
      active = false;
    };
  }, [item, page, version]);

  function clone() {
    if (!snapshot) return;
    if (rule)
      setSource(
        stringify({
          ...snapshot.document,
          id: uuid(),
          name: snapshot.document.name + " (copy)",
          version: "1.0.0",
        }),
      );
    else setName(name + " (copy)");
    setItem(null);
    setSnapshot(undefined);
    setVersion(undefined);
    setNotice("Copy created in this editor. Save to add it to the catalog.");
    setError("");
  }
  async function submit(publish: boolean, check = false) {
    setWorking(true);
    setNotice("");
    setError("");
    try {
      const base_version = item?.version || 0;
      const data = rule
        ? { source, publish, base_version }
        : { name, description, rules: pins, publish, base_version };
      if (check) {
        await api("/rules/validate", "POST", data);
        setNotice(
          "Valid structure. Verify the condition and macros on Windows with fibratus rules validate.",
        );
      } else {
        await api(
          "/" + page + (item ? "/" + item.id : ""),
          item ? "PUT" : "POST",
          data,
        );
        close(true);
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setWorking(false);
    }
  }

  return (
    <Modal
      width={910}
      title={(item ? (write ? "Edit " : "View ") : "New ") + noun}
      onClose={() => close()}
    >
      <div className="stack ru-editor">
        {error && (
          <div role="alert" className="error">
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="ru-ok">
            {notice}
          </div>
        )}
        {item && !snapshot ? (
          !error && <Loading />
        ) : (
          <>
            <div className="toolbar">
              <div className="row">
                {snapshot && (
                  <select
                    aria-label="Version history"
                    value={version}
                    onChange={(e) => setVersion(Number(e.target.value))}
                  >
                    {snapshot.history.map((h) => (
                      <option value={h.version} key={h.version}>
                        v{h.version} · {h.published ? "Published" : "Draft"} ·{" "}
                        {h.author} · {when(h.created)}
                      </option>
                    ))}
                  </select>
                )}
                {snapshot && write && (
                  <button onClick={clone}>
                    <Copy />
                    Clone
                  </button>
                )}
                {rule && write && !item && (
                  <>
                    <input
                      ref={file}
                      hidden
                      type="file"
                      accept=".yml,.yaml"
                      onChange={async (e) => {
                        const f = e.target.files?.[0];
                        if (!f) return;
                        setNotice("");
                        setError("");
                        if (f.size > 131072) {
                          setError("Choose a single YAML file up to 128 KiB.");
                          return;
                        }
                        try {
                          setSource((await f.text()).replace(/^\uFEFF/, ""));
                          setPreview(false);
                        } catch {
                          setError("Could not read file.");
                        }
                      }}
                    />
                    <button onClick={() => file.current?.click()}>
                      <Upload />
                      Import YAML
                    </button>
                  </>
                )}
              </div>
              {rule ? (
                <div className="row">
                  {write && (
                    <button onClick={() => setPreview(!preview)}>
                      {preview ? "Edit YAML" : "Preview"}
                    </button>
                  )}
                  {snapshot && (
                    <button
                      onClick={() =>
                        download(
                          "rule-" + item?.id + "-v" + version + ".yml",
                          snapshot.source,
                        )
                      }
                    >
                      <Download />
                      Saved YAML
                    </button>
                  )}
                </div>
              ) : (
                item?.published_version && (
                  <a href={"/api/v1/policies/" + item.id + "/export"} download>
                    Export published v{item.published_version} ↓
                  </a>
                )
              )}
            </div>
            {previous && (
              <div className="ru-compare">
                <div>
                  Selected revision
                  <Highlight source={snapshot?.source || ""} />
                </div>
                <div>
                  Latest revision
                  <Highlight source={latest} />
                </div>
              </div>
            )}
            {rule ? (
              <>
                <div>
                  {preview || !write ? (
                    <Highlight source={source} />
                  ) : (
                    <textarea
                      aria-label="Rule YAML"
                      spellCheck={false}
                      value={source}
                      className="ru-source"
                      maxLength={32768}
                      onChange={(e) => {
                        setSource(e.target.value);
                        setNotice("");
                      }}
                    />
                  )}
                  <p className="small muted">
                    One Fibratus 3.1.1 rule. Keep labels.severity in sync with
                    severity for HTTP alerts. Templates and response actions are
                    blocked.
                  </p>
                </div>
                {item && (
                  <div className="row">
                    Published in{" "}
                    {catalog.policies
                      .filter((p) => p.approved?.[item.id])
                      .map((p) => (
                        <button
                          key={p.id}
                          onClick={() => go("policies", { id: String(p.id) })}
                        >
                          {p.name} · rule v{p.approved?.[item.id]}
                        </button>
                      ))}
                    {!catalog.policies.some((p) => p.approved?.[item.id]) && (
                      <span className="muted">No policies</span>
                    )}
                  </div>
                )}
              </>
            ) : (
              <>
                <label>
                  Policy name
                  <input
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    maxLength={120}
                    readOnly={!write}
                  />
                </label>
                <label>
                  Description
                  <textarea
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    maxLength={3000}
                    rows={2}
                    readOnly={!write}
                  />
                </label>
                <div className="toolbar">
                  <h2>Published rules · {Object.keys(pins).length} selected</h2>
                  <input
                    placeholder="Filter rules"
                    aria-label="Filter rules"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  />
                </div>
                <div className="panel ru-options">
                  {!catalog.rules.some((r) => r.published_version) ? (
                    <Empty>Publish a rule to make it available here.</Empty>
                  ) : (
                    catalog.rules
                      .filter(
                        (r) =>
                          r.published_version &&
                          r.name.toLowerCase().includes(filter.toLowerCase()),
                      )
                      .map((r) => (
                        <div key={r.id} className="toolbar">
                          <label className="row">
                            <input
                              type="checkbox"
                              checked={!!pins[r.id]}
                              disabled={!write}
                              onChange={(e) => {
                                const next = { ...pins };
                                if (e.target.checked)
                                  next[r.id] = r.published_version!;
                                else delete next[r.id];
                                setPins(next);
                              }}
                            />
                            {r.name}{" "}
                            <span className="muted small">
                              v{pins[r.id] || r.published_version}
                            </span>
                          </label>
                          {write &&
                          pins[r.id] &&
                          pins[r.id] !== r.published_version ? (
                            <button
                              onClick={() =>
                                setPins({
                                  ...pins,
                                  [r.id]: r.published_version!,
                                })
                              }
                            >
                              Update to v{r.published_version}
                            </button>
                          ) : (
                            <Badge
                              value={r.approved?.severity || "Unspecified"}
                            />
                          )}
                        </div>
                      ))
                  )}
                </div>
                <div className="muted small">
                  Publishing updates eligible endpoints set to follow this
                  policy on their next check-in. Pinned endpoints stay on their
                  selected version. Stock Fibratus requires manual export.
                </div>
                {item?.published_version && (
                  <div className="row">
                    <button
                      type="button"
                      onClick={() =>
                        go("deployments", { policy: String(item.id) })
                      }
                    >
                      View deployments
                    </button>
                    Group assignments
                    {catalog.groups
                      .filter((g) => g.policy_id === item.id)
                      .map((g) => (
                        <button
                          key={g.id}
                          onClick={() => go("groups", { id: String(g.id) })}
                        >
                          {g.name}
                        </button>
                      ))}
                    {user.role === "admin" && (
                      <button onClick={() => go("groups")}>
                        Manage groups <ArrowRight />
                      </button>
                    )}
                  </div>
                )}
              </>
            )}
            {write && (
              <div className="actions">
                {rule && (
                  <button
                    onClick={() => submit(false, true)}
                    disabled={working}
                  >
                    <Check />
                    Validate
                  </button>
                )}
                <button onClick={() => submit(false)} disabled={working}>
                  Save draft
                </button>
                <button
                  className="primary"
                  onClick={() => submit(true)}
                  disabled={working}
                >
                  {previous ? "Restore as new version" : "Publish " + noun}
                </button>
              </div>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}

export default function Rules(props: PageProps) {
  const { page, params, user, go } = props;
  const [q, setQ] = useState(params.get("q") || "");
  const [severity, setSeverity] = useState(""),
    [state, setState] = useState("");
  const [catalog, setCatalog] = useState<Catalog>(),
    [error, setError] = useState("");
  const [edit, setEdit] = useState<number | null>(
    Number(params.get("id")) || null,
  );
  const [tick, setTick] = useState(0);
  const isRule = page === "rules",
    write = ["admin", "engineer"].includes(user.role);
  useEffect(() => {
    let active = true;
    Promise.all(["/rules", "/policies", "/groups"].map((path) => api(path)))
      .then(
        ([r, p, g]) =>
          active &&
          setCatalog({ rules: r.items, policies: p.items, groups: g.items }),
      )
      .catch((e) => active && setError(e.message));
    return () => {
      active = false;
    };
  }, [tick]);
  if (error) return <div className="error">{error}</div>;
  if (!catalog) return <Loading />;
  if (page === "coverage") return <Coverage {...props} catalog={catalog} />;
  const all = isRule ? catalog.rules : catalog.policies;
  const list = all.filter(
    (r) =>
      (!state ||
        state ===
          (r.version === r.published_version ? "Published" : "Draft")) &&
      (!severity || ("severity" in r && r.severity === severity)) &&
      [
        r.name,
        r.draft_name,
        r.description,
        ...("tags" in r ? [r.technique, r.tactic, ...r.tags] : []),
      ]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  return (
    <>
      <Header
        title={isRule ? "Detection rules" : "Detection policies"}
        subtitle={
          isRule
            ? "Author custom IOAs here. View built-in rules and deploy published detections in Endpoint rules."
            : "Publish rule collections for managed deployments or manual export."
        }
      >
        <button onClick={() => go("endpoint-rules")}>Endpoint rules</button>
        {!isRule && (
          <button onClick={() => go("deployments")}>Deployments</button>
        )}
        {write && (
          <button className="primary" onClick={() => setEdit(0)}>
            <Plus />
            New {isRule ? "rule" : "policy"}
          </button>
        )}
      </Header>
      <div className="stack">
        <div className="toolbar">
          <div className="row">
            <input
              type="search"
              aria-label="Search catalog"
              placeholder={
                isRule ? "Search rules, tags, techniques…" : "Search policies…"
              }
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            {isRule && (
              <select
                aria-label="Severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
              >
                <option value="">All severities</option>
                {["critical", "high", "medium", "low"].map((s) => (
                  <option key={s} value={s}>
                    {s[0].toUpperCase() + s.slice(1)}
                  </option>
                ))}
              </select>
            )}
            <select
              aria-label="Revision state"
              value={state}
              onChange={(e) => setState(e.target.value)}
            >
              <option value="">All states</option>
              <option>Draft</option>
              <option>Published</option>
            </select>
          </div>
          <span className="muted small">
            {list.length} of {all.length} {page}
          </span>
        </div>
        <div className="panel table-wrap">
          {!list.length ? (
            <Empty>
              {all.length
                ? "No matching entries. Try different filters."
                : isRule
                  ? "Create a rule or import a single Fibratus YAML file in New rule."
                  : "Publish rules, then choose them in a new policy."}
            </Empty>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>{isRule ? "Rule" : "Policy"}</th>
                  <th>Revision</th>
                  {isRule ? (
                    <>
                      <th>Severity</th>
                      <th>Technique</th>
                      <th>Policies</th>
                    </>
                  ) : (
                    <>
                      <th>Rules</th>
                      <th>Host groups</th>
                      <th>Export</th>
                    </>
                  )}
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {list.map((r) => (
                  <tr
                    key={r.id}
                    className="clickable"
                    onClick={() => setEdit(r.id)}
                  >
                    <td>
                      <button className="ru-link" onClick={() => setEdit(r.id)}>
                        {isRule ? <FileCode2 /> : <Layers3 />}
                        {r.draft_name}
                      </button>
                      {"enabled" in r && !r.enabled && (
                        <span className="small muted">Disabled</span>
                      )}
                    </td>
                    <td>
                      <span className="row">
                        <Badge
                          value={
                            r.version === r.published_version
                              ? "Published"
                              : "Draft"
                          }
                        />
                        v{r.version}
                      </span>
                      {r.published_version &&
                        r.version !== r.published_version && (
                          <small>Published v{r.published_version}</small>
                        )}
                    </td>
                    {"severity" in r ? (
                      <>
                        <td>
                          <Badge value={r.severity || "Unspecified"} />
                        </td>
                        <td className="mono">{r.technique || "—"}</td>
                        <td>
                          {
                            catalog.policies.filter((p) => p.approved?.[r.id])
                              .length
                          }
                        </td>
                      </>
                    ) : (
                      <>
                        <td>{Object.keys(r.rules).length}</td>
                        <td>
                          {
                            catalog.groups.filter((g) => g.policy_id === r.id)
                              .length
                          }
                        </td>
                        <td>
                          {r.published_version ? (
                            <a
                              href={"/api/v1/policies/" + r.id + "/export"}
                              onClick={(e) => e.stopPropagation()}
                              download
                            >
                              v{r.published_version} ZIP ↓
                            </a>
                          ) : (
                            "—"
                          )}
                        </td>
                      </>
                    )}
                    <td className="muted">{when(r.created)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div className="small muted">
          Published revisions are available for export. Endpoint load status is
          unknown.
        </div>
      </div>
      {edit !== null && (
        <Editor
          {...props}
          catalog={catalog}
          selected={all.find((i) => i.id === edit) || null}
          close={(reload) => {
            setEdit(null);
            if (reload) setTick((t) => t + 1);
          }}
        />
      )}
    </>
  );
}

type CoverageData = {
  tactics: Record<string, string>;
  techniques: Record<string, [string, string[]]>;
  assigned: (Mapping & { id: number; name: string; version: number })[];
  observed: Record<string, number>;
};

function Coverage({ go, catalog, params }: PageProps & { catalog: Catalog }) {
  const [group, setGroup] = useState(""),
    [policy, setPolicy] = useState("");
  const [data, setData] = useState<CoverageData>(),
    [error, setError] = useState("");
  const [focus, setFocus] = useState(params.get("technique") || "");
  const [q, setQ] = useState(params.get("q") || ""),
    [only, setOnly] = useState("active");
  const [tactic, setTactic] = useState("");
  useEffect(() => {
    let active = true;
    const args = new URLSearchParams();
    if (group) args.set("group_id", group);
    if (policy) args.set("policy_id", policy);
    setError("");
    setData(undefined);
    api<CoverageData>("/coverage?" + args)
      .then((d) => active && setData(d))
      .catch((e) => active && setError(e.message));
    return () => {
      active = false;
    };
  }, [group, policy]);
  if (error) return <div className="error">{error}</div>;
  if (!data) return <Loading />;
  const mapped = (code: string) =>
    catalog.rules.filter(
      (r) => r.technique === code || r.approved?.technique === code,
    );
  const assigned = (code: string) =>
    data.assigned.filter((r) => r.technique === code && r.enabled);
  const entries = Object.entries(data.techniques).map(
    ([code, [name, ids]]) => ({
      code,
      name,
      ids,
      available: mapped(code).length,
      enabled: assigned(code).length,
      count: data.observed[code] || 0,
    }),
  );
  const shown = entries.filter(
    (x) =>
      [x.code, x.name]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()) &&
      (only === "all" ||
        (only === "active" &&
          (x.enabled || x.count || (!group && !policy && x.available))) ||
        (only === "enabled" && x.enabled) ||
        (only === "observed" && x.count)),
  );
  const tactics = Object.entries(data.tactics).filter(
    ([id]) => !tactic || tactic === id,
  );
  const panels = tactics
    .map(([id, name]) => ({
      id,
      name,
      items: shown.filter((t) => t.ids.includes(id)),
      total: entries.filter((t) => t.ids.includes(id)).length,
    }))
    .filter((t) => t.items.length);
  return (
    <>
      <Header
        title="MITRE ATT&CK"
        subtitle="Enterprise v16.1 • Technique mappings and retained detection activity"
      >
        <select
          value={group}
          aria-label="Host group"
          onChange={(e) => setGroup(e.target.value)}
        >
          <option value="">All host groups</option>
          {catalog.groups.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
        <select
          value={policy}
          aria-label="Published policy"
          onChange={(e) => setPolicy(e.target.value)}
        >
          <option value="">All policies</option>
          {catalog.policies
            .filter((p) => p.published_version)
            .map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
        </select>
      </Header>
      <div className="stack">
        <div className="panel ru-summary">
          {[
            ["Catalog mappings", entries.filter((x) => x.available).length],
            ["Enabled in policies", entries.filter((x) => x.enabled).length],
            ["Observed techniques", entries.filter((x) => x.count).length],
            ["Mapped detections", entries.reduce((n, t) => n + t.count, 0)],
          ].map(([title, count]) => (
            <div key={title} className="muted">
              <span>{title}</span>
              <b>{count}</b>
            </div>
          ))}
        </div>
        <div className="toolbar">
          <div className="row">
            <input
              aria-label="Search techniques"
              type="search"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                if (e.target.value) setOnly("all");
              }}
              placeholder="Technique name or ID"
            />
            <select
              aria-label="Tactic"
              value={tactic}
              onChange={(e) => setTactic(e.target.value)}
            >
              <option value="">All tactics</option>
              {Object.entries(data.tactics).map(([id, name]) => (
                <option value={id} key={id}>
                  {name}
                </option>
              ))}
            </select>
            <select
              aria-label="Mapping status"
              value={only}
              onChange={(e) => setOnly(e.target.value)}
            >
              <option value="active">Mapped or observed</option>
              <option value="enabled">Enabled in policy</option>
              <option value="observed">Observed</option>
              <option value="all">All techniques</option>
            </select>
          </div>
          <div className="row small">
            <span className="ru-enabled">● Enabled rules</span>
            <span className="ru-seen">● Detections</span>
          </div>
        </div>
        {panels.length ? (
          <div className="ru-matrix">
            {panels.map((t) => (
              <section key={t.id} className="panel">
                <div className="toolbar">
                  <h3>{t.name}</h3>
                  <small className="muted">
                    {t.items.length} / {t.total}
                  </small>
                </div>
                {t.items.map((x) => (
                  <button key={x.code} onClick={() => setFocus(x.code)}>
                    <span className="toolbar">
                      <span className="mono muted">{x.code}</span>
                      <span className="row">
                        <span className="ru-enabled" title="Enabled rules">
                          ● {x.enabled}
                        </span>
                        <span className="ru-seen" title="Detections">
                          ● {x.count}
                        </span>
                      </span>
                    </span>
                    {x.name}
                  </button>
                ))}
              </section>
            ))}
          </div>
        ) : (
          <Empty>
            No matching mappings or detections. Choose All techniques to explore
            the matrix.
          </Empty>
        )}
        <p className="muted small">
          Catalog mappings include drafts across all policies. Enabled counts
          use published policy revisions. Observations use retained alerts and
          current host assignments. Techniques can appear under multiple
          tactics. Neither mappings nor observed alerts prove endpoint coverage.
        </p>
      </div>
      {data.techniques[focus] && (
        <Modal
          title={focus + " · " + data.techniques[focus][0]}
          onClose={() => setFocus("")}
        >
          <div className="stack">
            <div className="row">
              {data.techniques[focus][1].map((id) => (
                <Badge key={id} value={data.tactics[id]} />
              ))}
            </div>
            <h3>Enabled policy revisions</h3>
            {assigned(focus).map((r) => (
              <button
                key={r.id + "-" + r.version}
                onClick={() =>
                  go("rules", { id: String(r.id), version: String(r.version) })
                }
              >
                {r.name} · v{r.version}
              </button>
            ))}
            {!assigned(focus).length && (
              <span className="muted">No enabled rules in this scope</span>
            )}
            <h3>Catalog rules</h3>
            {mapped(focus).map((r) => (
              <button
                key={r.id}
                onClick={() => go("rules", { id: String(r.id) })}
              >
                {r.draft_name}
              </button>
            ))}
            {!mapped(focus).length && (
              <span className="muted">No mappings in this catalog</span>
            )}
            <button onClick={() => go("alerts", { technique: focus })}>
              All detections for {focus}
              <ArrowRight />
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
