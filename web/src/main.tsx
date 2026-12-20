import {
  Component,
  lazy,
  Suspense,
  useEffect,
  useState,
  type ReactNode,
  type FormEvent,
} from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  Radio,
  ClipboardList,
  CloudUpload,
  Monitor,
  FolderTree,
  Activity,
  ShieldAlert,
  FileCode2,
  Layers3,
  Grid2X2,
  Search,
  ScanSearch,
  NotebookText,
  Plug,
  Users,
  KeyRound,
  ScrollText,
  BookOpen,
  HeartPulse,
  ListChecks,
  Database,
  MonitorCheck,
  PanelLeft,
  ChevronRight,
  ChevronsUpDown,
  LogOut,
  ArrowRight,
  FlaskConical,
  Menu,
  LockKeyhole,
  CircleHelp,
  type LucideIcon,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import "./theme.css";
import { api, Modal, Loading, roles, type User, type PageProps } from "./ui";
import { Admin, Password } from "./Admin";

const Enrollment = lazy(() => import("./Enrollment"));
const EndpointRules = lazy(() => import("./EndpointRules"));
const Investigations = lazy(() => import("./Investigations"));
const Live = lazy(() => import("./Live"));
const Deployments = lazy(() => import("./Deployments"));
const Dashboard = lazy(() => import("./Dashboard"));
const Investigation = lazy(() => import("./Investigation"));
const Rules = lazy(() => import("./Rules"));

type Session = { setup: boolean; demo: boolean; user: User | null };
const groups: [string, [string, string, LucideIcon][]][] = [
  ["Overview", [["dashboard", "Dashboard", LayoutDashboard]]],
  [
    "Endpoints",
    [
      ["endpoints", "All endpoints", Monitor],
      ["enrollment", "Sensor enrollment", MonitorCheck],
      ["groups", "Host groups", FolderTree],
      ["deployments", "Deployments", CloudUpload],
      ["sensors", "Sensor health", Activity],
    ],
  ],
  [
    "Detections",
    [
      ["alerts", "Detection feed", ShieldAlert],
      ["endpoint-rules", "Endpoint rules", ListChecks],
      ["rules", "Detection rules", FileCode2],
      ["policies", "Detection policies", Layers3],
      ["coverage", "MITRE ATT&CK", Grid2X2],
    ],
  ],
  [
    "Investigation",
    [
      ["telemetry", "Telemetry", Database],
      ["live", "Live activity", Radio],
      ["investigations", "Investigation sessions", ClipboardList],
      ["events", "Event explorer", Search],
      ["workspace", "Workspace", NotebookText],
    ],
  ],
  [
    "Administration",
    [
      ["integrations", "Integrations", Plug],
      ["users", "Users and roles", Users],
      ["keys", "API keys", KeyRound],
      ["audit", "Audit log", ScrollText],
      ["system", "System health", HeartPulse],
      ["docs", "Documentation", BookOpen],
    ],
  ],
];
const adminOnly = ["enrollment", "users", "keys", "audit", "system"];
function Brand() {
  return (
    <a className="brand" href="#dashboard">
      <img src="/panoptic.svg" alt="" width="33" height="33" />
      <span>Panoptic</span>
    </a>
  );
}

function Auth({
  setup,
  onAuth,
}: {
  setup: boolean;
  onAuth: (s: Session) => void;
}) {
  const [error, setError] = useState(""),
    [saving, setSaving] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      onAuth(
        await api(
          setup ? "/setup" : "/login",
          "POST",
          Object.fromEntries(new FormData(e.currentTarget)),
        ),
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }
  return (
    <main className="auth">
      <div>
        <Brand />
        <form className="panel stack" onSubmit={submit}>
          <div>
            <h1>{setup ? "Create administrator" : "Sign in to Panoptic"}</h1>
            <p className="muted">
              {setup
                ? "Set up your local security console."
                : "Use your local console credentials."}
            </p>
          </div>
          {setup && (
            <label>
              Setup token
              <input name="token" required type="password" autoComplete="off" />
              <span className="small muted">
                Run this on the server to retrieve the token
              </span>
              <code>docker compose exec panoptic cat /data/setup-token</code>
            </label>
          )}
          <label>
            Username
            <input
              name="username"
              required
              autoComplete="username"
              maxLength={64}
              minLength={2}
              pattern="[a-zA-Z0-9][a-zA-Z0-9_.@\-]{1,63}"
              title="Start with a letter or number. Use 2–64 letters, numbers, periods, @, underscores or hyphens."
            />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              required
              minLength={setup ? 12 : 1}
              maxLength={128}
              autoComplete={setup ? "new-password" : "current-password"}
            />
            {setup && (
              <span className="small muted">
                Choose a unique password of 12–128 characters.
              </span>
            )}
          </label>
          {error && (
            <div role="alert" className="error">
              {error}
            </div>
          )}
          <button className="primary" disabled={saving}>
            {saving
              ? "Please wait…"
              : setup
                ? "Create administrator"
                : "Sign in"}{" "}
            <ArrowRight />
          </button>
        </form>
      </div>
    </main>
  );
}
class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? (
      <div className="error">
        Unable to display this page.{" "}
        <button onClick={() => location.reload()}>Reload console</button>
      </div>
    ) : (
      this.props.children
    );
  }
}

function Console({
  user,
  demo,
  onAuth,
}: {
  user: User;
  demo: boolean;
  onAuth: (s: Session) => void;
}) {
  const [hash, setHash] = useState(location.hash),
    [narrow, setNarrow] = useState(
      localStorage.getItem("sidebar") === "compact",
    ),
    [overlay, setOverlay] = useState(""),
    [q, setQ] = useState(""),
    [error, setError] = useState("");
  const [page, query] = (hash.slice(1) || "dashboard").split("?");
  const allowed = groups.map(([label, items]) => ({
    label,
    items: items.filter(
      ([id]) =>
        user.role === "admin" ||
        (!adminOnly.includes(id) &&
          (id !== "investigations" || user.role === "analyst")),
    ),
  }));
  const group = allowed.find((g) => g.items.some(([id]) => id === page)),
    title = group?.items.find(([id]) => id === page)?.[1] || "Page unavailable";
  const go: PageProps["go"] = (name, params) => {
    setOverlay("");
    location.hash = name + (params ? "?" + new URLSearchParams(params) : "");
  };
  useEffect(() => {
    const navigate = () => {
      setOverlay("");
      setHash(location.hash);
      window.scrollTo(0, 0);
    };
    const key = (e: KeyboardEvent) => {
      if (
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === "k" &&
        !document.querySelector("dialog[open]")
      ) {
        e.preventDefault();
        setQ("");
        setOverlay("search");
      }
      if (e.key === "Escape" && overlay === "nav") setOverlay("");
    };
    window.addEventListener("hashchange", navigate);
    window.addEventListener("keydown", key);
    return () => {
      window.removeEventListener("hashchange", navigate);
      window.removeEventListener("keydown", key);
    };
  }, [overlay]);
  useEffect(() => {
    document.title = title + " · Panoptic";
  }, [title]);
  const props = { page, params: new URLSearchParams(query), user, demo, go };
  const Page =
    page === "enrollment"
      ? Enrollment
      : page === "endpoint-rules"
        ? EndpointRules
        : page === "investigations"
          ? Investigations
          : page === "live"
            ? Live
            : page === "deployments"
              ? Deployments
              : page === "dashboard"
                ? Dashboard
                : [
                      "endpoints",
                      "groups",
                      "sensors",
                      "alerts",
                      "telemetry",
                      "events",
                      "workspace",
                    ].includes(page)
                  ? Investigation
                  : ["rules", "policies", "coverage"].includes(page)
                    ? Rules
                    : Admin;
  const initials = user.username.slice(0, 2).toUpperCase();
  function account() {
    setError("");
    setOverlay("account");
  }
  return (
    <div
      className={
        "shell" +
        (narrow ? " compact" : "") +
        (overlay === "nav" ? " show-nav" : "")
      }
    >
      {overlay === "nav" && (
        <button
          aria-label="Close menu"
          className="scrim"
          onClick={() => setOverlay("")}
        />
      )}
      <aside className="side">
        <Brand />
        <nav>
          {allowed.map(({ label, items }) => (
            <div className="nav-group" key={label}>
              <h3>{label}</h3>
              {items.map(([id, name, Icon]) => (
                <a
                  key={id}
                  title={name}
                  href={"#" + id}
                  onClick={() => setOverlay("")}
                  aria-label={name}
                  aria-current={page === id ? "page" : undefined}
                >
                  <Icon />
                  <span>{name}</span>
                </a>
              ))}
            </div>
          ))}
        </nav>
        <button
          className="account ghost"
          onClick={account}
          aria-label="Account"
        >
          <b className="avatar">{initials}</b>
          <span>
            {user.username}
            <small>{roles[user.role]}</small>
          </span>
          <ChevronsUpDown />
        </button>
      </aside>
      <div className="shell-main">
        <div className="top-bar">
          <button
            className="icon ghost toggle"
            aria-label={narrow ? "Expand navigation" : "Collapse navigation"}
            onClick={() => {
              setNarrow(!narrow);
              localStorage.setItem("sidebar", narrow ? "full" : "compact");
            }}
          >
            <PanelLeft size={18} />
          </button>
          <button
            className="icon ghost mobile-menu"
            aria-label="Open navigation"
            onClick={() => setOverlay("nav")}
          >
            <Menu />
          </button>
          <span className="crumb">
            {group?.label}
            <ChevronRight size={13} />
          </span>
          <span className="crumb-title">{title}</span>
          <div className="top-right">
            <button
              className="search-trigger"
              onClick={() => {
                setQ("");
                setOverlay("search");
              }}
              aria-label="Search console"
            >
              <Search size={15} />
              <span>Search console</span>
              <kbd>Ctrl K</kbd>
            </button>
            {demo && (
              <span className="demo" title="All records are synthetic">
                <FlaskConical size={14} />
                Demo data
              </span>
            )}
            <a className="help" href="#docs" aria-label="Help">
              <CircleHelp size={19} />
            </a>
          </div>
        </div>
        <main className="content">
          <Boundary key={hash}>
            <Suspense fallback={<Loading />}>
              {group ? (
                <Page {...props} />
              ) : (
                <div className="panel pad">
                  Page unavailable. <a href="#dashboard">Return to dashboard</a>
                </div>
              )}
            </Suspense>
          </Boundary>
        </main>
      </div>
      {overlay === "account" && (
        <Modal title="Account" onClose={() => setOverlay("")} width={400}>
          <div className="stack">
            <div className="row">
              <b className="avatar">{initials}</b>
              <div>
                {user.username}
                <div className="muted">{roles[user.role]}</div>
              </div>
            </div>
            {demo ? (
              <p className="muted">
                This demo uses synthetic data and signs you in automatically.
              </p>
            ) : (
              <>
                <button onClick={() => setOverlay("password")}>
                  <LockKeyhole />
                  Change password
                </button>
                <button
                  onClick={async () => {
                    try {
                      onAuth(await api("/logout", "POST"));
                      go("dashboard");
                    } catch (e) {
                      setError((e as Error).message);
                    }
                  }}
                >
                  <LogOut />
                  Sign out
                </button>
              </>
            )}
            {error && <div className="error">{error}</div>}
          </div>
        </Modal>
      )}
      {overlay === "password" && <Password close={() => setOverlay("")} />}
      {overlay === "search" && (
        <Modal title="Search console" onClose={() => setOverlay("")}>
          <div className="stack">
            <input
              autoFocus
              aria-label="Search"
              placeholder="Search pages, hosts or activity…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <div className="command">
              {q.trim() &&
                [
                  ["alerts", "detections"],
                  ["events", "events"],
                  ["endpoints", "endpoints"],
                  ["rules", "rules"],
                ].map(([id, name]) => (
                  <button
                    key={id}
                    className="ghost"
                    onClick={() => go(id, { q: q.trim() })}
                  >
                    <ScanSearch />
                    Search {name} for “{q}”
                  </button>
                ))}
              {allowed
                .flatMap(({ items }) => items)
                .filter(([, name]) =>
                  name.toLowerCase().includes(q.toLowerCase()),
                )
                .map(([id, name, Icon]) => (
                  <button className="ghost" key={id} onClick={() => go(id)}>
                    <Icon />
                    {name}
                  </button>
                ))}
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

function App() {
  const [session, setSession] = useState<Session | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    const load = () =>
      api("/session")
        .then(setSession)
        .catch((e) => setError(e.message));
    void load();
    window.addEventListener("session-ended", load);
    return () => window.removeEventListener("session-ended", load);
  }, []);
  if (error)
    return (
      <main className="auth">
        <div className="stack">
          <Brand />
          {error}
          <button onClick={() => location.reload()}>Retry</button>
        </div>
      </main>
    );
  if (!session) return <Loading />;
  if (!session.user) return <Auth setup={session.setup} onAuth={setSession} />;
  return (
    <Console user={session.user} demo={session.demo} onAuth={setSession} />
  );
}
createRoot(document.getElementById("root")!).render(<App />);
