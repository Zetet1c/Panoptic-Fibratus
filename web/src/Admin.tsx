import { useState, useEffect, type FormEvent } from "react";
import {
  ArrowUpRight,
  Plus,
  RefreshCw,
  KeyRound,
  ChevronRight,
  ChevronLeft,
} from "lucide-react";
import {
  api,
  Header,
  roles,
  Loading,
  Badge,
  Modal,
  Empty,
  when,
  type PageProps,
} from "./ui";
import "./admin.css";

type Member = { id: number; username: string; role: string; disabled: boolean };
type Key = {
  id: number;
  name: string;
  scopes: string[];
  created: string;
  last_used: string;
  revoked: boolean;
};
type Entry = {
  id: number;
  username: string;
  timestamp: string;
  action: string;
  detail: string;
};
type System = {
  database_bytes: number;
  alerts: number;
  events: number;
  failures: number;
  last_ingest: string;
  last_poll: string;
  retention_days: number;
  raw_days: number;
  version: string;
};
const scopes = [
  "alerts",
  "events",
  "endpoints",
  "health",
  "audit",
  "rules",
  "policies",
];
const permissions: Record<string, string> = {
  admin:
    "Manage endpoints, policies, credentials and users. Review the audit log.",
  engineer: "Author, validate and publish rules and policies.",
  analyst: "Triage detections and add investigation notes.",
  viewer: "View inventory, policies and activity.",
  siem: "Poll selected datasets using a scoped key. No interactive login.",
};

function useSubmit() {
  const [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  return {
    submit:
      (fn: (fields: FormData) => Promise<void>) =>
      async (e: FormEvent<HTMLFormElement>) => {
        e.preventDefault();
        setError("");
        setBusy(true);
        try {
          await fn(new FormData(e.currentTarget));
        } catch (e) {
          setError((e as Error).message);
        } finally {
          setBusy(false);
        }
      },
    busy,
    message: error && (
      <div className="error" role="alert">
        {error}
      </div>
    ),
  };
}
function useData<T>(path: string) {
  const [data, set] = useState<T>(),
    [error, setError] = useState(""),
    [count, setCount] = useState(0);
  const refresh = () => setCount((v) => v + 1);
  useEffect(() => {
    let alive = true;
    setError("");
    set(undefined);
    api<T>(path)
      .then((d) => {
        if (alive) set(d);
      })
      .catch((e) => {
        if (alive) setError(e.message);
      });
    return () => {
      alive = false;
    };
  }, [path, count]);
  return {
    data,
    refresh,
    waiting: error ? (
      <div className="error row">
        {error}
        <button onClick={refresh}>Retry</button>
      </div>
    ) : (
      <Loading />
    ),
  };
}

export function Password({ close }: { close: () => void }) {
  const { submit, message, busy } = useSubmit();
  const [done, set] = useState(false);
  return (
    <Modal title="Change password" onClose={close} width={430}>
      {done ? (
        <div className="stack">
          Password changed. Other sessions have ended.
          <button onClick={close}>Close</button>
        </div>
      ) : (
        <form
          className="stack"
          onSubmit={submit(async (f) => {
            await api("/password", "POST", Object.fromEntries(f));
            set(true);
          })}
        >
          <label>
            Current password
            <input
              name="password"
              required
              type="password"
              autoComplete="current-password"
            />
          </label>
          <label>
            New password (12–128 characters)
            <input
              name="new_password"
              required
              type="password"
              minLength={12}
              maxLength={128}
              autoComplete="new-password"
            />
          </label>
          {message}
          <button disabled={busy} className="primary">
            Change password
          </button>
        </form>
      )}
    </Modal>
  );
}

function Users({ user, demo }: PageProps) {
  const { data, refresh, waiting } = useData<{ items: Member[] }>("/users");
  const [member, set] = useState<Member | null>();
  return (
    <>
      <Header
        title="Users and roles"
        subtitle={
          demo
            ? "User changes are disabled in demo mode."
            : "Manage local accounts and permissions."
        }
      >
        {!demo && (
          <button className="primary" onClick={() => set(null)}>
            <Plus />
            Add user
          </button>
        )}
      </Header>
      <div className="stack">
        {!data ? (
          waiting
        ) : (
          <div className="panel table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((m) => (
                  <tr key={m.id}>
                    <td>
                      {m.username}
                      {user.username === m.username && " (you)"}
                    </td>
                    <td>{roles[m.role]}</td>
                    <td>
                      <Badge value={m.disabled ? "Disabled" : "Active"} />
                    </td>
                    <td>
                      {!demo && m.username !== user.username && (
                        <button onClick={() => set(m)}>Edit</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <section className="panel pad">
          <h2>Permissions</h2>
          {Object.entries(roles).map(([key, name]) => (
            <div className="admin-item" key={key}>
              <b>{name}</b>
              <span className="muted">{permissions[key]}</span>
            </div>
          ))}
        </section>
      </div>
      {member !== undefined && (
        <UserForm
          member={member}
          close={() => set(undefined)}
          saved={() => {
            set(undefined);
            refresh();
          }}
        />
      )}
    </>
  );
}
function UserForm({
  member,
  close,
  saved,
}: {
  member: Member | null;
  close: () => void;
  saved: () => void;
}) {
  const { submit, busy, message } = useSubmit();
  return (
    <Modal
      title={member ? "Edit " + member.username : "Add user"}
      onClose={close}
    >
      <form
        className="stack"
        onSubmit={submit(async (f) => {
          const password = f.get("password"),
            role = f.get("role");
          if (member)
            await api("/users/" + member.id, "PATCH", {
              role,
              disabled: f.has("disabled"),
              ...(password ? { password } : {}),
            });
          else
            await api("/users", "POST", {
              username: f.get("username"),
              password,
              role,
            });
          saved();
        })}
      >
        {!member && (
          <label>
            Username
            <input
              name="username"
              required
              minLength={2}
              maxLength={64}
              pattern="[a-zA-Z0-9][a-zA-Z0-9_.@\-]{1,63}"
              title="Start with a letter or number. Use 2–64 letters, numbers, periods, @, underscores or hyphens."
              autoComplete="off"
            />
          </label>
        )}
        <label>
          Role
          <select name="role" defaultValue={member?.role || "viewer"}>
            {Object.entries(roles)
              .filter(([k]) => k !== "siem")
              .map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
          </select>
        </label>
        <label>
          {member ? "Reset password (optional)" : "Password"}
          <input
            type="password"
            name="password"
            required={!member}
            minLength={12}
            maxLength={128}
            autoComplete="new-password"
          />
          <span className="muted">12–128 characters</span>
        </label>
        {member && (
          <>
            <label className="row">
              <input
                type="checkbox"
                name="disabled"
                defaultChecked={member.disabled}
              />
              Disable account
            </label>
            <p className="muted">Saving ends all sessions for this user.</p>
          </>
        )}
        {message}
        <div className="actions">
          <button disabled={busy} className="primary">
            {member ? "Save changes" : "Create user"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Keys({ demo }: PageProps) {
  const { data, refresh, waiting } = useData<{ items: Key[] }>("/keys");
  const [choice, set] = useState<Key | null>();
  return (
    <>
      <Header
        title="API keys"
        subtitle={
          demo
            ? "Key management is disabled in demo mode."
            : "Create read-only credentials for SIEM polling. To rotate, issue a replacement before revoking the old key."
        }
      >
        {!demo && (
          <button className="primary" onClick={() => set(null)}>
            <Plus />
            Create API key
          </button>
        )}
      </Header>
      {!data ? (
        waiting
      ) : (
        <div className="panel table-wrap">
          {!data.items.length ? (
            <Empty>No API keys have been issued.</Empty>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Scopes</th>
                  <th>Created</th>
                  <th>Last used</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((k) => (
                  <tr key={k.id}>
                    <td>{k.name}</td>
                    <td>{k.scopes.join(", ")}</td>
                    <td>{when(k.created)}</td>
                    <td>{when(k.last_used)}</td>
                    <td>
                      <Badge value={k.revoked ? "Revoked" : "Active"} />
                    </td>
                    <td>
                      {!k.revoked && !demo && (
                        <button onClick={() => set(k)}>Revoke</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      {choice !== undefined && (
        <KeyForm
          choice={choice}
          close={() => set(undefined)}
          refresh={refresh}
        />
      )}
    </>
  );
}
function KeyForm({
  choice,
  close,
  refresh,
}: {
  choice: Key | null;
  close: () => void;
  refresh: () => void;
}) {
  const { submit, busy, message } = useSubmit(),
    [token, setToken] = useState("");
  return (
    <Modal
      title={
        choice
          ? "Revoke API key"
          : token
            ? "Save your API key"
            : "Create API key"
      }
      onClose={close}
    >
      {token ? (
        <div className="stack">
          <p>Store this secret securely. You can only see it once.</p>
          <input
            readOnly
            value={token}
            aria-label="API key"
            onFocus={(e) => e.target.select()}
            className="mono"
          />
          <button onClick={close}>Done</button>
        </div>
      ) : (
        <form
          className="stack"
          onSubmit={submit(async (f) => {
            if (choice) {
              await api("/keys/" + choice.id + "/revoke", "POST");
              close();
            } else {
              if (!f.getAll("scopes").length)
                throw new Error("Select at least one scope.");
              setToken(
                (
                  await api("/keys", "POST", {
                    name: f.get("name"),
                    scopes: f.getAll("scopes"),
                  })
                ).token,
              );
            }
            refresh();
          })}
        >
          {choice ? (
            <p>
              Revoking <b>{choice.name}</b> immediately stops polling with this
              key. This cannot be undone.
            </p>
          ) : (
            <>
              <label>
                Key name
                <input
                  name="name"
                  required
                  maxLength={80}
                  placeholder="Elastic production"
                />
              </label>
              <h3>Read scopes</h3>
              <div className="row">
                {scopes.map((s) => (
                  <label key={s} className="row">
                    <input type="checkbox" name="scopes" value={s} />
                    {s}
                  </label>
                ))}
              </div>
            </>
          )}
          {message}
          <div className="actions">
            <button disabled={busy} className={choice ? "danger" : "primary"}>
              {choice ? "Revoke key" : "Create API key"}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

function Audit() {
  const [q, set] = useState(""),
    [offset, page] = useState(0);
  const { data, refresh, waiting } = useData<{ items: Entry[]; total: number }>(
    "/audit?limit=40&offset=" + offset + "&q=" + encodeURIComponent(q),
  );
  return (
    <>
      <Header title="Audit log">
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            set(String(new FormData(e.currentTarget).get("q")));
            page(0);
            refresh();
          }}
        >
          <input
            name="q"
            type="search"
            placeholder="User, action or detail"
            aria-label="Audit search"
          />
          <button>Search</button>
        </form>
      </Header>
      {!data ? (
        waiting
      ) : (
        <div className="panel">
          <div className="table-wrap">
            {!data.items.length ? (
              <Empty>No matching entries.</Empty>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>User</th>
                    <th>Action</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((row) => (
                    <tr key={row.id}>
                      <td>{when(row.timestamp)}</td>
                      <td>{row.username}</td>
                      <td className="mono">{row.action}</td>
                      <td
                        style={{
                          whiteSpace: "normal",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {row.detail}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          <div className="toolbar pad">
            <span className="muted">
              {data.total ? offset + 1 : 0}–{offset + data.items.length} of{" "}
              {data.total}
            </span>
            <div className="row">
              <button
                className="icon"
                aria-label="Previous page"
                disabled={!offset}
                onClick={() => page(offset - 40)}
              >
                <ChevronLeft />
              </button>
              <button
                className="icon"
                aria-label="Next page"
                disabled={offset + 40 >= data.total}
                onClick={() => page(offset + 40)}
              >
                <ChevronRight />
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
function Health() {
  const { data: d, refresh, waiting } = useData<System>("/system");
  return (
    <>
      <Header
        title="System health"
        subtitle="Server activity and configured retention limits."
      >
        <button onClick={refresh}>
          <RefreshCw />
          Refresh
        </button>
      </Header>
      {!d ? (
        waiting
      ) : (
        <div className="panel pad">
          {[
            ["Panoptic version", d.version],
            ["Database size", (d.database_bytes / 1048576).toFixed(2) + " MiB"],
            ["Stored detections", d.alerts],
            ["Stored events", d.events],
            ["Ingestion failures", d.failures],
            ["Last ingestion", when(d.last_ingest)],
            ["Last API key use", when(d.last_poll)],
            ["Detection retention", d.retention_days + " days"],
            ["Raw event retention", d.raw_days + " days"],
          ].map(([name, value]) => (
            <div className="admin-item" key={name}>
              <b>{name}</b>
              {value}
            </div>
          ))}
        </div>
      )}
    </>
  );
}

const docs: Record<string, string> = {
  QUICKSTART: "Quickstart",
  INSTALLATION: "Installation",
  PORTAL_ACCESS: "Direct HTTPS access",
  ENROLLMENT: "Sensor enrollment and managed rules",
  ENDPOINT_MANAGEMENT: "Endpoint views and navigation",
  FIBRATUS_SETUP: "Fibratus setup",
  ENDPOINT_ONBOARDING: "Endpoint onboarding",
  DETECTION_RULES: "Detection rules",
  POLICIES: "Policies",
  DEPLOYMENTS: "Managed deployments",
  LIVE_INVESTIGATION: "Live activity and handoff",
  INVESTIGATIONS: "Investigation sessions",
  SENSOR_HEALTH: "Sensor health",
  API: "REST API",
  ELASTIC_INTEGRATION: "Elastic Security",
  SPLUNK_INTEGRATION: "Splunk Enterprise Security",
  BACKUP_RESTORE: "Backups and recovery",
  UPGRADING: "Upgrade guide",
  TROUBLESHOOTING: "Troubleshooting",
  ARCHITECTURE: "Architecture",
  SECURITY_ARCHITECTURE: "Security architecture",
  FIBRATUS_ARCHITECTURE: "Fibratus compatibility",
  LIMITATIONS: "Known limitations",
  ROADMAP: "Roadmap",
};
function Guide({ name }: { name: string }) {
  return (
    <a
      className="panel pad toolbar"
      target="_blank"
      rel="noreferrer"
      href={name === "interactive" ? "/api/docs" : "/guide/" + name + ".md"}
    >
      {docs[name] || "Interactive API reference"}
      <ArrowUpRight />
    </a>
  );
}
function Integrations({ go, user }: PageProps) {
  return (
    <>
      <Header
        title="Integrations"
        subtitle="Configure read-only polling from your SIEM using a scoped API key."
      >
        {user.role === "admin" && (
          <button className="primary" onClick={() => go("keys")}>
            <KeyRound />
            Manage API keys
          </button>
        )}
      </Header>
      <div className="stack">
        <section className="panel pad stack">
          <h2>SIEM polling</h2>
          <p className="muted">
            Use the integration guides to configure your collector. Key usage
            confirms access to Panoptic. Verify delivery in the destination
            platform.
          </p>
          <div className="admin-grid">
            <Guide name="ELASTIC_INTEGRATION" />
            <Guide name="SPLUNK_INTEGRATION" />
            <Guide name="API" />
          </div>
        </section>
        <section className="panel pad stack">
          <h2>Test detection polling</h2>
          <p className="muted">
            Run with a key that has the alerts scope and the HTTPS origin of
            this console.
          </p>
          <pre>
            {
              'curl --fail --header "Authorization: Bearer $PANOPTIC_KEY" \\\n  "$PANOPTIC_ORIGIN/api/v1/alerts?cursor=0&limit=1"'
            }
          </pre>
          <Guide name="interactive" />
        </section>
      </div>
    </>
  );
}
export function Admin(props: PageProps) {
  switch (props.page) {
    case "users":
      return <Users {...props} />;
    case "keys":
      return <Keys {...props} />;
    case "system":
      return <Health />;
    case "audit":
      return <Audit />;
    case "integrations":
      return <Integrations {...props} />;
    default:
      return (
        <>
          <Header
            title="Documentation"
            subtitle="Local operator guides and API reference."
          />
          <div className="admin-grid">
            {["interactive", ...Object.keys(docs)].map((name) => (
              <Guide key={name} name={name} />
            ))}
          </div>
        </>
      );
  }
}
