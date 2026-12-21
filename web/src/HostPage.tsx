import { lazy, Suspense, useState, type ReactNode } from "react";
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  GitBranch,
  History,
  Layers3,
  Monitor,
  Pencil,
  Radio,
  RefreshCw,
  ShieldAlert,
  Stethoscope,
} from "lucide-react";
import { Badge, Empty, Loading, when, type PageProps } from "./ui";
import { Fields, useQuery, type Endpoint } from "./inventoryShared";
import "./host.css";

const EndpointRules = lazy(() => import("./EndpointRules"));

export type Host = Endpoint & {
  effective_policy_id: number | null;
  policy_version: number | null;
  enrollment_policy_id: number | null;
  enrollment_policy_name: string | null;
  enrollment_policy_version: number | null;
  last_issue: string | null;
  check_error: string | null;
  setup_error: string | null;
};

const tabs = {
  overview: "Overview",
  detections: "Detections",
  activity: "Activity",
  rules: "Detection rules",
  policies: "Policies",
  health: "Sensor health",
  history: "History",
};
type Tab = keyof typeof tabs;
export function hostTab(params: URLSearchParams): Tab {
  const tab = params.get("tab");
  return tab && Object.hasOwn(tabs, tab) ? (tab as Tab) : "overview";
}

type HostProps = PageProps & {
  host: Host;
  items: Endpoint[];
  back: string;
  // The list and each record tab keep independent filters in the URL.
  link: (tab: Tab, id?: number) => string;
  refresh: number;
  reload: () => void;
  edit: () => void;
  rotate: () => void;
  children: ReactNode;
};

function Hostname({ name }: { name: string }) {
  const [status, setStatus] = useState("");
  return (
    <div className="row host-name">
      <h1>{name}</h1>
      <button
        className="ghost icon"
        aria-label="Copy hostname"
        title="Copy hostname"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(name);
            setStatus("Copied");
          } catch {
            setStatus("Select the hostname to copy it manually.");
          }
          window.setTimeout(() => setStatus(""), 2500);
        }}
      >
        {status === "Copied" ? <Check /> : <Copy />}
      </button>
      <span role="status" className="small muted">
        {status}
      </span>
    </div>
  );
}

const serviceMode = (host: Host) =>
  !host.checked ? "No report" : host.managed ? "Managed" : "Inventory only";
const collection = (e: Host) =>
  e.mode === "raw" ? "Raw telemetry" : "Detections";
const policySource = (e: Host) =>
  e.policy_id
    ? "Endpoint override"
    : e.effective_policy_id
      ? "Inherited from group"
      : "Unassigned";
const revision = (name: string | null, version: number | null) =>
  name && version ? name + " · v" + version : name || "Unassigned";

function Overview({ host: e, link, children }: HostProps) {
  return (
    <div className="stack">
      <div className="host-summary panel">
        <a href={link("health")}>
          <span>
            <Stethoscope />
            Last check-in
          </span>
          <strong>{e.checked ? when(e.checked) : "No report yet"}</strong>
          <small>
            {e.checked ? serviceMode(e) : "Service state unverified"}
          </small>
        </a>
        <a href={link("activity")}>
          <span>
            <Activity />
            Latest receipt
          </span>
          <strong>{e.last_seen ? when(e.last_seen) : "No traffic yet"}</strong>
          <small>{collection(e)} collection</small>
        </a>
        <a href={link("detections")}>
          <span>
            <ShieldAlert />
            Detections
          </span>
          <strong>{e.alerts.toLocaleString()}</strong>
          <small>
            {e.last_alert
              ? "Latest " + when(e.last_alert)
              : "No matches received"}
          </small>
        </a>
        <a href={link("policies")}>
          <span>
            <Layers3 />
            Desired policy
          </span>
          <strong>{revision(e.policy_name, e.policy_version)}</strong>
          <small>
            {e.group_name || "Ungrouped"}
            {e.effective_policy_id && " · " + policySource(e)}
          </small>
        </a>
      </div>
      <div className="host-columns">
        <section className="panel pad stack">
          <div className="toolbar">
            <h2>Recent activity</h2>
            <a href={link("activity")}>
              View activity <ArrowRight size={14} />
            </a>
          </div>
          {children}
        </section>
        <div className="stack">
          <section className="panel pad stack">
            <h2>Device details</h2>
            <Fields
              values={{
                "IP address": e.ip,
                "Operating system": e.os,
                Fibratus: e.version,
                "Host group": e.group_name || "Ungrouped",
                Created: when(e.created),
                "Endpoint ID": e.id,
              }}
            />
            {!!e.tags.length && (
              <div className="row host-tags">
                {e.tags.map((t) => (
                  <span key={t}>{t}</span>
                ))}
              </div>
            )}
            {e.notes && <p className="host-notes">{e.notes}</p>}
          </section>
          <section className="panel pad stack">
            <div className="toolbar">
              <h2>Sensor health</h2>
              <a href={link("health")}>
                View details <ArrowRight size={14} />
              </a>
            </div>
            <p className="muted">{e.reason}</p>
            <div className="toolbar">
              <a href={link("rules")}>Review detection rules</a>
              <a href={link("history")}>View history</a>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

function Health({ host: e, link, rotate, user, go }: HostProps) {
  return (
    <div className="host-columns">
      <section className="panel pad stack">
        <div className="toolbar">
          <h2>Service and check-ins</h2>
          <Badge value={e.health} />
        </div>
        <p>{e.reason}</p>
        <Fields
          values={{
            Enrollment: e.setup || "Manual",
            "Last service state": e.service || "Unreported",
            "Last check-in": when(e.checked),
            "Rule sync": serviceMode(e),
            Fibratus: e.version,
            Collection: collection(e),
          }}
        />
        {e.setup_error && (
          <p className="error">Setup reported a problem at {e.setup_error}.</p>
        )}
        {e.check_error && (
          <p className="error">
            Last check-in reported a problem at {e.check_error}.
          </p>
        )}
        <p className="muted">
          {e.managed
            ? "Managed sensors normally report every five minutes. If the report is overdue, check the Panoptic Sensor Check-in task on Windows."
            : e.checked
              ? "This device provided a one-time inventory. Ongoing health reports require the managed task."
              : "A service report requires the Windows enrollment helper. Receiving events alone cannot verify service health."}
        </p>
        <div className="row">
          <a href={link("rules")}>Review detection rules</a>
          <a href="/guide/SENSOR_HEALTH.md" target="_blank" rel="noreferrer">
            Health guide ↗
          </a>
        </div>
        {user.role === "admin" && (
          <div className="row">
            {!e.managed && (
              <button onClick={() => go("enrollment")}>
                Sensor enrollment
              </button>
            )}
            <button onClick={rotate}>Rotate credential</button>
          </div>
        )}
      </section>
      <section className="panel pad stack">
        <h2>Traffic received</h2>
        <Fields
          values={{
            "First receipt": when(e.first_seen),
            "Latest receipt": when(e.last_seen),
            "Last detection": when(e.last_alert),
            "Last raw event": when(e.last_event),
          }}
        />
        <p className="muted">
          {e.mode === "raw"
            ? "Raw mode forwards events and disables local detection in this instance."
            : "Detection mode forwards matches only. A quiet device can check in without sending events."}
        </p>
        {e.last_issue && <p>Most recent recorded rejection · {e.last_issue}</p>}
        <div className="row">
          <a href={link("activity")}>View activity</a>
          <a href={link("history")}>View history</a>
        </div>
      </section>
    </div>
  );
}

function Policies({ host: e, go, edit, user, link, refresh }: HostProps) {
  const delivery = useQuery<{
    state: string;
    reason: string;
    observed_version: number | null;
    heartbeat: string | null;
  }>("/deployments/" + e.id, refresh);
  return (
    <div className="host-columns">
      <div className="stack">
        <section className="panel pad stack">
          <div className="toolbar">
            <h2>Desired policy</h2>
            {user.role === "admin" && (
              <button onClick={edit}>Edit assignment</button>
            )}
          </div>
          <Fields
            values={{
              "Published policy": e.effective_policy_id ? (
                <a href={"#policies?id=" + e.effective_policy_id}>
                  {revision(e.policy_name, e.policy_version)}
                </a>
              ) : (
                "Unassigned"
              ),
              Source: policySource(e),
              "Host group": e.group_name || "Ungrouped",
            }}
          />
          <p className="muted">
            An endpoint override takes priority over its group. Changing the
            assignment alone does not update a stock installation.
          </p>
        </section>
        <section className="panel pad stack">
          <h2>Stock sensor configuration</h2>
          <Fields
            values={{
              "Enrollment policy": e.enrollment_policy_id
                ? revision(
                    e.enrollment_policy_name,
                    e.enrollment_policy_version,
                  )
                : "No policy snapshot",
              "Rule sync": serviceMode(e),
            }}
          />
          <p className="muted">
            The enrollment policy is fixed when the enrollment grant is issued.
            Group and host rule settings can change the desired configuration.
            Compare it with the last inventory to verify delivery.
          </p>
          <div className="row">
            <a href={link("rules")}>Compare detection rules</a>
            {e.group_id && (
              <a href={"#endpoint-rules?group=" + e.group_id}>
                Group settings ↗
              </a>
            )}
          </div>
        </section>
      </div>
      <section className="panel pad stack">
        <h2>Optional native deployment</h2>
        <p className="muted">
          This separate delivery mechanism requires the custom Fibratus build.
        </p>
        {delivery.data ? (
          <>
            <Fields
              values={{
                State: delivery.data.state,
                "Reported revision": delivery.data.observed_version
                  ? "v" + delivery.data.observed_version
                  : "Unreported",
                "Last heartbeat": when(delivery.data.heartbeat),
              }}
            />
            <p>{delivery.data.reason}</p>
            <div>
              <button onClick={() => go("deployments", { id: String(e.id) })}>
                Deployment status <ArrowRight />
              </button>
            </div>
          </>
        ) : (
          delivery.fallback
        )}
      </section>
    </div>
  );
}

function HostHistory({ host, refresh, user }: HostProps) {
  const { data, fallback } = useQuery<{
    items: { timestamp: string; kind: string; title: string; detail: string }[];
  }>("/endpoints/" + host.id + "/history", refresh);
  return (
    <section className="panel pad stack">
      <h2>Endpoint history</h2>
      <p className="muted">
        Up to 50 recent milestones and changes. Check-in and receipt times
        reflect the latest reports.
        {user.role === "admin"
          ? ""
          : " Administrative audit entries are restricted."}
      </p>
      {!data ? (
        fallback
      ) : !data.items.length ? (
        <Empty>No history recorded.</Empty>
      ) : (
        <ol className="host-history">
          {data.items.map((item, index) => (
            <li key={index}>
              <time dateTime={item.timestamp} title={item.timestamp}>
                {when(item.timestamp)}
              </time>
              <div>
                {item.kind === "failure" ? <ShieldAlert /> : <History />}
                <div>
                  <strong>{item.title}</strong>
                  {item.detail && <p className="muted">{item.detail}</p>}
                </div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

export function HostPage(props: HostProps) {
  const {
    host: e,
    items,
    page,
    params,
    go,
    user,
    link,
    back,
    reload,
    edit,
    children,
  } = props;
  const endpoint = String(e.id),
    tab = hostTab(params);
  const index = items.findIndex((h) => h.id === e.id);
  const prev = items[index - 1],
    next = index >= 0 ? items[index + 1] : undefined;
  return (
    <div className="host-page stack">
      <div className="toolbar host-location">
        <a href={back}>
          <ArrowLeft size={15} />
          Back to {page === "sensors" ? "sensor health" : "all endpoints"}
        </a>
        {index >= 0 && items.length > 1 && (
          <div className="row">
            <span className="muted">
              {index + 1} of {items.length} on this page
            </span>
            <button
              aria-label="Previous endpoint"
              title={prev?.hostname}
              className="icon"
              disabled={!prev}
              onClick={() => (location.hash = link(tab, prev.id))}
            >
              <ChevronLeft />
            </button>
            <button
              aria-label="Next endpoint"
              title={next?.hostname}
              className="icon"
              disabled={!next}
              onClick={() => {
                if (next) location.hash = link(tab, next.id);
              }}
            >
              <ChevronRight />
            </button>
          </div>
        )}
      </div>
      <header className="toolbar host-header">
        <div className="row host-identity">
          <div className="host-icon">
            <Monitor size={22} />
          </div>
          <div>
            <Hostname name={e.hostname} />
            <div className="row small muted">
              <Badge value={e.health} />
              {[e.ip, e.os, e.version && "Fibratus " + e.version]
                .filter(Boolean)
                .join(" · ")}
            </div>
          </div>
        </div>
        <div className="row">
          <button
            aria-label="Refresh endpoint"
            title="Refresh endpoint"
            className="icon"
            onClick={reload}
          >
            <RefreshCw />
          </button>
          {user.role === "admin" && (
            <button onClick={edit}>
              <Pencil />
              Edit endpoint
            </button>
          )}
          <button onClick={() => go("live", { endpoint })}>
            <Radio />
            Live activity
          </button>
          <button onClick={() => go("workspace", { endpoint })}>
            <GitBranch />
            Investigate
          </button>
          {["analyst", "admin"].includes(user.role) && (
            <button
              className="primary"
              onClick={() => go("investigations", { endpoint })}
            >
              Start session
            </button>
          )}
        </div>
      </header>
      <nav aria-label="Endpoint views" className="host-tabs">
        {(Object.keys(tabs) as Tab[]).map((key) => (
          <a
            key={key}
            aria-current={key === tab ? "page" : undefined}
            aria-label={tabs[key]}
            href={link(key)}
          >
            {tabs[key]}
            {key === "detections" && <span>{e.alerts.toLocaleString()}</span>}
          </a>
        ))}
      </nav>
      {tab === "overview" ? (
        <Overview {...props} />
      ) : tab === "health" ? (
        <Health {...props} />
      ) : tab === "policies" ? (
        <Policies {...props} />
      ) : tab === "history" ? (
        <HostHistory {...props} />
      ) : tab === "rules" ? (
        <Suspense fallback={<Loading />}>
          <EndpointRules
            {...props}
            deviceMode={e.mode}
            params={new URLSearchParams({ endpoint })}
          />
        </Suspense>
      ) : (
        children
      )}
    </div>
  );
}
