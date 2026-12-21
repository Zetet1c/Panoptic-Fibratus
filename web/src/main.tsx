import {
  Component,
  lazy,
  Suspense,
  useEffect,
  useLayoutEffect,
  useRef,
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
type Destination = [string, string, LucideIcon];
const groups: [string, Destination[]][] = [
  ["Overview", [["dashboard", "Dashboard", LayoutDashboard]]],
  [
    "Endpoints",
    [
      ["endpoints", "All endpoints", Monitor],
      ["sensors", "Sensor health", Activity],
      ["groups", "Host groups", FolderTree],
      ["deployments", "Deployments", CloudUpload],
      ["enrollment", "Sensor enrollment", MonitorCheck],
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
      ["events", "Event explorer", Search],
      ["live", "Live activity", Radio],
      ["investigations", "Investigation sessions", ClipboardList],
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
    <a className="brand" href="#dashboard" aria-label="Panoptic">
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

type HostMatch = { id: number; hostname: string; ip: string };
type Command = {
  key: string;
  name: string;
  hint?: string;
  Icon: LucideIcon;
  run: () => void;
};

function ConsoleSearch({
  pages,
  go,
  close,
}: {
  pages: Destination[];
  go: PageProps["go"];
  close: () => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const selected = useRef<HTMLButtonElement>(null);
  const [value, setValue] = useState("");
  const [choice, setChoice] = useState("");
  const [hosts, setHosts] = useState<HostMatch[] | null>();
  const q = value.trim();
  const findHosts = q.length >= 2;
  useEffect(() => input.current?.focus(), []);
  useEffect(() => {
    if (!findHosts) return;
    let current = true;
    const timer = setTimeout(async () => {
      const params = new URLSearchParams({
        q,
        limit: "5",
        sort: "hostname",
        order: "asc",
      });
      try {
        const { items } = await api<{ items: HostMatch[] }>(
          "/endpoints?" + params,
        );
        if (current)
          setHosts(items.map(({ id, hostname, ip }) => ({ id, hostname, ip })));
      } catch {
        if (current) setHosts(null);
      }
    }, 200);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [q, findHosts]);

  const commands: Command[] = pages
    .filter(
      ([id, name]) =>
        name.toLowerCase().includes(q.toLowerCase()) ||
        id.includes(q.toLowerCase()),
    )
    .map(([key, name, Icon]) => ({
      key,
      name,
      Icon,
      hint: "Page",
      run: () => go(key),
    }));
  for (const { id, hostname, ip } of hosts || []) {
    commands.push({
      key: "host-" + id,
      name: hostname,
      Icon: Monitor,
      hint: ip || "Endpoint",
      run: () => go("endpoints", { id: String(id) }),
    });
  }
  if (q) {
    for (const [id, name] of [
      ["endpoints", "endpoints"],
      ["alerts", "detections"],
      ["events", "events"],
      ["rules", "rules"],
    ]) {
      commands.push({
        key: "search-" + id,
        name: `Search ${name} for “${q}”`,
        Icon: ScanSearch,
        run: () => go(id, { q }),
      });
    }
  }
  // Keep the user's selection when endpoint results arrive above it.
  const active =
    commands.find((command) => command.key === choice) || commands[0];
  useEffect(() => {
    selected.current?.scrollIntoView({ block: "nearest" });
  }, [active.key, hosts, q]);

  return (
    <Modal title="Search console" onClose={close}>
      <div className="stack">
        <input
          ref={input}
          role="combobox"
          aria-label="Search"
          aria-controls="console-results"
          aria-expanded="true"
          aria-autocomplete="list"
          aria-activedescendant={"result-" + active.key}
          autoComplete="off"
          maxLength={256}
          placeholder="Find a page, hostname or IP address…"
          value={value}
          onChange={(e) => {
            if (e.target.value.trim() !== q) setHosts(undefined);
            setChoice("");
            setValue(e.target.value);
          }}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (e.key === "Enter") {
              e.preventDefault();
              active.run();
            } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
              e.preventDefault();
              const next =
                commands.indexOf(active) + (e.key === "ArrowDown" ? 1 : -1);
              setChoice(
                commands[(next + commands.length) % commands.length].key,
              );
            }
          }}
        />
        <div
          className="command"
          id="console-results"
          role="listbox"
          aria-label="Search results"
        >
          {commands.map(({ key, name, Icon, hint, run }) => (
            <button
              key={key}
              className="ghost"
              id={"result-" + key}
              role="option"
              aria-label={name}
              aria-selected={active.key === key}
              tabIndex={-1}
              ref={active.key === key ? selected : null}
              onMouseDown={(e) => e.preventDefault()}
              onClick={run}
            >
              <Icon />
              <span>{name}</span>
              {hint && <small>{hint}</small>}
            </button>
          ))}
        </div>
        <div className="muted small" role="status">
          {findHosts && hosts === undefined
            ? "Finding endpoints…"
            : hosts === null
              ? "Endpoint suggestions unavailable. You can still search inventory."
              : "↑ ↓ to move · Enter to open · Esc to close"}
        </div>
      </div>
    </Modal>
  );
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
  const nav = useRef<HTMLElement>(null);
  const menu = useRef<HTMLButtonElement>(null);
  const listScroll = useRef(0);
  const [hash, setHash] = useState(location.hash),
    [narrow, setNarrow] = useState(
      () => localStorage.getItem("sidebar") === "compact",
    ),
    [collapsed, setCollapsed] = useState(
      () =>
        localStorage.getItem("sidebar-groups")?.split(",").filter(Boolean) ?? [
          "Administration",
        ],
    ),
    [overlay, setOverlay] = useState(""),
    [error, setError] = useState("");
  const [page, query] = (hash.slice(1) || "dashboard").split("?");
  const params = new URLSearchParams(query);
  // Inventory owns its filter and detail state. Other pages still initialize
  // forms from the URL on mount, so preserve their existing reset behavior.
  const inventory = page === "endpoints" || page === "sensors";
  const pageKey = inventory ? page : hash;
  const id = inventory ? params.get("id") : null;
  const tab = id && (params.get("tab") || "overview");
  function toggleGroup(label: string) {
    const next = collapsed.includes(label)
      ? collapsed.filter((name) => name !== label)
      : [...collapsed, label];
    setCollapsed(next);
    localStorage.setItem("sidebar-groups", next.join(","));
  }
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
    // Apply list controls in the current input event. A quick sort can run
    // before hashchange and otherwise replace a just-submitted search.
    if (inventory && name === page && !id && !params?.id)
      setHash(location.hash);
  };
  useEffect(() => {
    const navigate = () => {
      if (inventory && !id) listScroll.current = window.scrollY;
      setOverlay("");
      setHash(location.hash);
    };
    const key = (e: KeyboardEvent) => {
      if (
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === "k" &&
        !document.querySelector("dialog[open]")
      ) {
        e.preventDefault();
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
  }, [overlay, inventory, id]);
  useLayoutEffect(() => {
    listScroll.current = 0;
  }, [page]);
  useLayoutEffect(() => {
    window.scrollTo(0, id ? 0 : listScroll.current);
  }, [pageKey, id, tab]);
  const menuOpen = overlay === "nav";
  useEffect(() => {
    const active =
      nav.current?.querySelector<HTMLAnchorElement>("a[aria-current]");
    active?.scrollIntoView({ block: "nearest" });
    if (menuOpen) active?.focus();
  }, [page, narrow, menuOpen]);
  useEffect(() => {
    if (!menuOpen) return;
    const trigger = menu.current;
    const mobile = window.matchMedia("(max-width: 850px)");
    const close = () => setOverlay("");
    mobile.addEventListener("change", close);
    return () => {
      mobile.removeEventListener("change", close);
      trigger?.focus({ preventScroll: true });
    };
  }, [menuOpen]);
  useEffect(() => {
    document.title = title + " · Panoptic";
  }, [title]);
  const props = { page, params, user, demo, go };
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
        "shell" + (narrow ? " compact" : "") + (menuOpen ? " show-nav" : "")
      }
    >
      {menuOpen && (
        <button
          aria-label="Close menu"
          className="scrim"
          onClick={() => setOverlay("")}
        />
      )}
      <aside
        className="side"
        id="navigation"
        onClick={(event) => {
          if ((event.target as Element).closest("a")) setOverlay("");
        }}
      >
        <Brand />
        <nav ref={nav} aria-label="Console">
          {allowed.map(({ label, items }) => (
            <div className="nav-group" key={label}>
              {items.length > 1 && (
                <h3>
                  <button
                    className="ghost"
                    aria-expanded={!collapsed.includes(label)}
                    aria-controls={"nav-" + label}
                    onClick={() => toggleGroup(label)}
                  >
                    {label}
                    <ChevronRight size={13} />
                  </button>
                </h3>
              )}
              <div id={"nav-" + label}>
                {items.map(([id, name, Icon]) => (
                  <a
                    key={id}
                    title={name}
                    href={"#" + id}
                    aria-label={name}
                    aria-current={page === id ? "page" : undefined}
                  >
                    <Icon />
                    <span>{name}</span>
                  </a>
                ))}
              </div>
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
      <div className="shell-main" inert={menuOpen}>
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
            ref={menu}
            aria-expanded={menuOpen}
            aria-controls="navigation"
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
              onClick={() => setOverlay("search")}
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
          <Boundary key={pageKey}>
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
        <ConsoleSearch
          pages={allowed.flatMap(({ items }) => items)}
          go={go}
          close={() => setOverlay("")}
        />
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
