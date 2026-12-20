import { useEffect, useState } from "react";
import {
  Ban,
  Check,
  CircleHelp,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  MonitorCheck,
  Plus,
  RefreshCw,
  ShieldCheck,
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
import Guided from "./Guided";
import "./enrollment.css";

type Device = {
  endpoint_id: number;
  hostname: string;
  registered: string;
  status: "registered" | "configured" | "failed";
  reported: string | null;
  error: string;
  last_seen: string | null;
};
type Invite = {
  id: number;
  name: string;
  created: string;
  created_by: string;
  expires: string;
  revoked: string | null;
  state: "active" | "expired" | "revoked" | "exhausted";
  group_name: string | null;
  policy_name: string | null;
  policy_version: number | null;
  max_uses: number;
  uses: number;
  devices: Device[];
};
type Overview = {
  items: Invite[];
  command: string;
  adopt_command: string;
  origin: string;
  version: string;
  installer_url: string;
  release_url: string;
  ready: boolean;
};
type Catalog = {
  groups: { id: number; name: string; policy_id: number | null }[];
  policies: { id: number; name: string; published_version: number }[];
};
const path = "/enrollment-tokens";
const policyName = (invite: Invite) =>
  invite.policy_name
    ? invite.policy_name + " · v" + invite.policy_version
    : "Stock rules only";

function CopyValue({ label, value }: { label: string; value: string }) {
  const [status, setStatus] = useState("");
  useEffect(() => {
    if (!status) return;
    const timer = setTimeout(() => setStatus(""), 4000);
    return () => clearTimeout(timer);
  }, [status]);
  return (
    <div className="row">
      <button
        type="button"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            setStatus("Copied");
          } catch {
            setStatus("Clipboard unavailable. Select and copy manually.");
          }
        }}
      >
        {status === "Copied" ? <Check /> : <Copy />}
        {label}
      </button>
      {status && <small role="status">{status}</small>}
    </div>
  );
}

function InstallCommand({ value, label }: { value: string; label: string }) {
  return (
    <div className="stack">
      <CopyValue label={label} value={value} />
      <details>
        <summary>Review PowerShell</summary>
        <pre>{value}</pre>
      </details>
    </div>
  );
}

function SetupWarning({ demo }: { demo: boolean }) {
  return (
    <section className="panel pad enrollment-warning">
      <ShieldCheck />
      <div>
        <h2>
          {demo
            ? "Enrollment is disabled in the demo"
            : "Set up a trusted HTTPS address"}
        </h2>
        <p>
          {demo
            ? "Use a production console with HTTPS to issue real credentials."
            : "From your Ubuntu checkout run sudo python3 scripts/setup.py to enable the private portal. For an external proxy, set PANOPTIC_ORIGIN and recreate the service."}{" "}
          <a href="/guide/PORTAL_ACCESS.md" target="_blank" rel="noreferrer">
            HTTPS setup guide ↗
          </a>
        </p>
      </div>
    </section>
  );
}

function Setup({ data }: { data: Overview }) {
  const [adopt, setAdopt] = useState(false);
  return (
    <>
      {data.ready && (
        <div className="row">
          <button
            className={!adopt ? "primary" : ""}
            aria-pressed={!adopt}
            onClick={() => setAdopt(false)}
          >
            New Windows host
          </button>
          <button
            className={adopt ? "primary" : ""}
            aria-pressed={adopt}
            onClick={() => setAdopt(true)}
          >
            Already sending to Panoptic
          </button>
        </div>
      )}
      <section className="panel enrollment-steps">
        <div>
          <h2>
            <KeyRound />
            {adopt ? "1. Keep your endpoint" : "1. Create a token"}
          </h2>
          <p>
            {adopt
              ? "Reuse your current detection host, credential and history. No new token is needed."
              : "Choose a host group or keep the defaults for one device and 24 hours. Keep the token dialog open."}
          </p>
          <p>
            Windows must trust the portal certificate. Use a stock Fibratus{" "}
            {data.version} installation{!adopt && " or a clean Windows x64 VM"}.
          </p>
        </div>
        <div>
          <h2>
            <Download />
            2. Run as administrator
          </h2>
          <p>
            Paste into elevated PowerShell. The command downloads the unsigned
            release candidate and verifies its SHA-256 before launch.
          </p>
          {data.ready && (
            <InstallCommand
              label={adopt ? "Copy adoption command" : "Copy install command"}
              value={adopt ? data.adopt_command : data.command}
            />
          )}
        </div>
        <div>
          <h2>
            <MonitorCheck />
            3. Confirm enrollment
          </h2>
          <p>
            Confirm <code>{data.origin || "your portal"}</code>
            {!adopt && " and paste your token at the hidden prompt"}. Choose
            managed rules for five-minute health reports and updates through
            Windows Task Scheduler.
          </p>
          <a href="#sensors">Check sensor health</a> ·{" "}
          <a href="#endpoint-rules">Review rules</a>
        </div>
      </section>
      <details className="panel pad">
        <summary>Manual download and deployment tools</summary>
        <p>
          <a href={data.installer_url}>Download installer</a> ·{" "}
          <a href={data.release_url}>Release checksums</a> ·{" "}
          <a href="/guide/ENROLLMENT.md" target="_blank" rel="noreferrer">
            Deployment guide
          </a>
        </p>
        {data.ready && <CopyValue label="Copy address" value={data.origin} />}
      </details>
    </>
  );
}

function Issue({
  command,
  close,
  reload,
  origin,
}: {
  command: string;
  close: () => void;
  reload: () => void;
  origin: string;
}) {
  const [catalog, setCatalog] = useState<Catalog>();
  const [name, setName] = useState("");
  const [group, setGroup] = useState("");
  const [policy, setPolicy] = useState("");
  const [hours, setHours] = useState("24");
  const [limit, setLimit] = useState("1");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [issued, setIssued] = useState<{ token: string; invite: Invite }>();
  const [visible, show] = useState(false);

  useEffect(() => {
    let active = true;
    Promise.all([api("/groups"), api("/policies")])
      .then(([groups, policies]) => {
        if (active)
          setCatalog({
            groups: groups.items,
            policies: policies.items.filter(
              (p: Catalog["policies"][number]) => p.published_version,
            ),
          });
      })
      .catch((err) => {
        if (active) setError(err.message);
      });
    return () => {
      active = false;
    };
  }, []);

  if (issued)
    return (
      <Modal title="Enrollment token created" onClose={close}>
        <div className="stack enrollment">
          <div>
            <h3>{issued.invite.name}</h3>
            <p className="muted">
              {issued.invite.group_name || "Ungrouped"} ·{" "}
              {policyName(issued.invite)}
            </p>
            <p className="muted">
              Expires {when(issued.invite.expires)} · Limit{" "}
              {issued.invite.max_uses}
            </p>
          </div>
          <p>
            Copy this token now. It cannot be retrieved after closing this
            dialog. Share it through a secure channel separately from the
            installer.
          </p>
          <p>
            First run this command in elevated PowerShell on the Windows host.
            It checks the installer checksum before launch.
          </p>
          <InstallCommand label="Copy install command" value={command} />
          <p>Then paste the token only at the hidden prompt.</p>
          <div className="row enrollment-secret">
            <input
              className="mono"
              type={visible ? "text" : "password"}
              readOnly
              value={issued.token}
              autoComplete="off"
              aria-label="Enrollment token"
              onFocus={(e) => e.target.select()}
            />
            <button
              className="icon"
              aria-label={visible ? "Hide token" : "Reveal token"}
              onClick={() => show(!visible)}
            >
              {visible ? <EyeOff /> : <Eye />}
            </button>
          </div>
          <p className="small">
            Use only with <code>{origin}</code>. Keep the token out of links,
            command lines and shared logs.
          </p>
          <div className="toolbar">
            <CopyValue label="Copy token" value={issued.token} />
            <button className="primary" onClick={close}>
              Done
            </button>
          </div>
        </div>
      </Modal>
    );

  const inherited = catalog?.groups.find(
    (g) => g.id === Number(group),
  )?.policy_id;
  const initial = catalog?.policies.find(
    (p) => p.id === (Number(policy) || inherited),
  );

  return (
    <Modal
      title="New enrollment token"
      onClose={() => {
        if (!busy) close();
      }}
    >
      <form
        className="stack enrollment"
        onSubmit={async (e) => {
          e.preventDefault();
          if (busy || !catalog || name.trim().length < 3) return;
          setBusy(true);
          setError("");
          try {
            setIssued(
              await api(path, "POST", {
                name: name.trim(),
                hours: Number(hours),
                max_uses: Number(limit),
                group_id: Number(group) || null,
                policy_id: Number(policy) || null,
              }),
            );
            reload();
          } catch (err) {
            setError((err as Error).message);
          } finally {
            setBusy(false);
          }
        }}
      >
        {!catalog && !error && <Loading />}
        {catalog && (
          <>
            <label>
              Token name
              <input
                required
                minLength={3}
                maxLength={80}
                placeholder="Finance pilot"
                value={name}
                disabled={busy}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <div className="enrollment-fields">
              <label>
                Expires in hours
                <input
                  required
                  type="number"
                  min={1}
                  max={168}
                  value={hours}
                  disabled={busy}
                  onChange={(e) => setHours(e.target.value)}
                />
              </label>
              <label>
                Maximum enrollments
                <input
                  required
                  type="number"
                  min={1}
                  max={500}
                  value={limit}
                  disabled={busy}
                  onChange={(e) => setLimit(e.target.value)}
                />
              </label>
            </div>
            <label>
              Host group
              <select
                value={group}
                disabled={busy}
                onChange={(e) => setGroup(e.target.value)}
              >
                <option value="">Ungrouped</option>
                {catalog.groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Detection policy
              <select
                value={policy}
                disabled={busy}
                onChange={(e) => setPolicy(e.target.value)}
              >
                <option value="">
                  {inherited ? "Use group policy" : "Stock rules only"}
                </option>
                {catalog.policies.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} · v{p.published_version}
                  </option>
                ))}
              </select>
            </label>
            <div className="enrollment-preview">
              <h3>
                {initial
                  ? initial.name + " · v" + initial.published_version
                  : "Stock rules only"}
              </h3>
              <p className="small">
                {initial
                  ? "The token fixes the published revision at issue time. It installs supported process rules once and assigns the policy to each endpoint."
                  : "New sensors keep their local rules."}{" "}
                Opt into managed rules on Windows to apply changes from Endpoint
                rules.
              </p>
            </div>
          </>
        )}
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
            disabled={!catalog || busy || name.trim().length < 3}
          >
            {busy ? "Generating…" : "Generate token"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Details({
  invite,
  revoke,
  close,
  reload,
  error,
}: {
  error: string;
  invite: Invite;
  revoke: () => void;
  close: () => void;
  reload: () => void;
}) {
  return (
    <Modal title={invite.name} width={900} onClose={close}>
      <div className="stack enrollment">
        <div className="toolbar">
          <div className="row">
            <Badge value={invite.state} />
            <span>
              {invite.uses} of {invite.max_uses} used
            </span>
          </div>
          <button onClick={reload}>
            <RefreshCw />
            Refresh devices
          </button>
        </div>
        {error && (
          <p className="error" role="alert">
            {error} Device status may be outdated.
          </p>
        )}
        <div className="enrollment-preview">
          <h3>
            {invite.group_name || "Ungrouped"} · {policyName(invite)}
          </h3>
          <p className="small">
            Token #{invite.id} · Created by {invite.created_by} on{" "}
            {when(invite.created)} · Expires {when(invite.expires)}
            {invite.revoked && " · Revoked " + when(invite.revoked)}
          </p>
        </div>
        <div>
          <h2>Enrolled devices</h2>
          <p className="small">
            Setup status comes from the installer. Last receipt shows the latest
            accepted event batch. Quiet detection sensors may have no traffic.
          </p>
        </div>
        {!invite.devices.length ? (
          <Empty>No devices have registered with this token.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Endpoint</th>
                  <th>Registered</th>
                  <th>Setup status</th>
                  <th>Reported</th>
                  <th>Last receipt</th>
                  <th>Review</th>
                </tr>
              </thead>
              <tbody>
                {invite.devices.map((d) => (
                  <tr key={d.endpoint_id}>
                    <td>
                      <a href={"#endpoints?id=" + d.endpoint_id}>
                        {d.hostname}
                      </a>
                    </td>
                    <td>{when(d.registered)}</td>
                    <td>
                      <Badge value={d.status} />
                      {d.error && <small className="error"> · {d.error}</small>}
                    </td>
                    <td>{when(d.reported)}</td>
                    <td>{when(d.last_seen)}</td>
                    <td>
                      <a href={"#endpoint-rules?endpoint=" + d.endpoint_id}>
                        Rules
                      </a>{" "}
                      ·{" "}
                      <a href={"#telemetry?endpoint=" + d.endpoint_id}>
                        Telemetry
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="actions">
          {invite.state === "active" && (
            <button className="danger" onClick={revoke}>
              <Ban />
              Revoke token
            </button>
          )}
          <button onClick={close}>Done</button>
        </div>
      </div>
    </Modal>
  );
}

function Revoke({
  invite,
  close,
  revoked,
}: {
  invite: Invite;
  close: () => void;
  revoked: (updated: Invite) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return (
    <Modal
      title="Revoke enrollment token?"
      onClose={() => {
        if (!busy) close();
      }}
    >
      <div className="stack enrollment">
        <p>
          Revoking{" "}
          <strong>
            {invite.name} (#{invite.id})
          </strong>{" "}
          blocks further registrations immediately. Existing devices keep their
          credentials and continue reporting.
        </p>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <div className="actions">
          <button disabled={busy} onClick={close}>
            Cancel
          </button>
          <button
            className="danger"
            disabled={busy}
            onClick={async () => {
              if (busy) return;
              setBusy(true);
              try {
                revoked(await api(path + "/" + invite.id + "/revoke", "POST"));
              } catch (err) {
                setError((err as Error).message);
                setBusy(false);
              }
            }}
          >
            Confirm revocation
          </button>
        </div>
      </div>
    </Modal>
  );
}

function Console({ demo }: { demo: boolean }) {
  const [advanced, setAdvanced] = useState(false);
  const [data, setData] = useState<Overview>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [tick, refresh] = useState(0);
  const [search, setSearch] = useState("");
  const [state, filter] = useState("");
  const [dialog, setDialog] = useState<"create" | "detail" | "revoke">();
  const [id, select] = useState<number>();
  const [page, setPage] = useState(0);
  const reload = () => refresh((n) => n + 1);
  const close = () => setDialog(undefined);
  useEffect(() => {
    let live = true;
    setError("");
    api<Overview>(path)
      .then((result) => {
        if (live) setData(result);
      })
      .catch((err) => {
        if (live) setError(err.message);
      });
    return () => {
      live = false;
    };
  }, [tick]);

  const active = data?.items.find((i) => i.id === id);
  const query = search.trim().toLowerCase();
  const matches =
    data?.items.filter(
      (i) =>
        (!state || state === i.state) &&
        (!query ||
          [
            i.name,
            i.group_name,
            i.policy_name,
            ...i.devices.map((d) => d.hostname),
          ].some((v) => v?.toLowerCase().includes(query))),
    ) ?? [];
  const size = 20;
  const index = Math.min(
    page,
    Math.max(0, Math.ceil(matches.length / size) - 1),
  );
  function open(invite: Invite, kind: "detail" | "revoke") {
    setNotice("");
    select(invite.id);
    setDialog(kind);
  }
  return (
    <div className="enrollment">
      <Header
        title="Sensor enrollment"
        subtitle="Connect Windows devices to Panoptic with the official Fibratus sensor."
      >
        <a
          className="row"
          href="/guide/ENROLLMENT.md"
          target="_blank"
          rel="noreferrer"
        >
          <CircleHelp />
          Guide
        </a>
        <button onClick={reload}>
          <RefreshCw />
          Refresh
        </button>
        {advanced && (
          <button
            className="primary"
            disabled={!data?.ready || !!error}
            onClick={() => {
              setNotice("");
              setDialog("create");
            }}
          >
            <Plus />
            Create token
          </button>
        )}
      </Header>
      <div className="stack">
        <div
          className="enrollment-modes"
          role="group"
          aria-label="Enrollment method"
        >
          <button aria-pressed={!advanced} onClick={() => setAdvanced(false)}>
            <MonitorCheck /> Guided setup
          </button>
          <button aria-pressed={advanced} onClick={() => setAdvanced(true)}>
            <KeyRound /> Advanced · Tokens &amp; adoption
          </button>
        </div>
        {error && (
          <p role="alert" className="error">
            {error} Refresh to check the latest enrollment status.
          </p>
        )}
        {advanced && notice && <p role="status">{notice}</p>}
        {!data && !error && <Loading />}
        {data && !data.ready && <SetupWarning demo={demo} />}
        {data?.ready && !advanced && (
          <Guided
            origin={data.origin}
            version={data.version}
            tick={tick}
            reload={reload}
          />
        )}
        {data && advanced && (
          <>
            <Setup data={data} />
            <section className="panel">
              <div className="toolbar pad">
                <h2>Enrollment tokens · {matches.length}</h2>
                <div className="row">
                  <input
                    aria-label="Search tokens"
                    placeholder="Token, group, policy or host"
                    type="search"
                    value={search}
                    onChange={(e) => {
                      setSearch(e.target.value);
                      setPage(0);
                    }}
                  />
                  <select
                    aria-label="Token status"
                    value={state}
                    onChange={(e) => {
                      filter(e.target.value);
                      setPage(0);
                    }}
                  >
                    <option value="">All statuses</option>
                    <option value="active">Active</option>
                    <option value="revoked">Revoked</option>
                    <option value="expired">Expired</option>
                    <option value="exhausted">Exhausted</option>
                  </select>
                </div>
              </div>
              {!matches.length ? (
                <Empty>
                  {data.items.length
                    ? "No tokens match your filters."
                    : data.ready
                      ? "Create your first token to enroll a Windows device."
                      : "No enrollment tokens issued."}
                </Empty>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Token</th>
                        <th>Status</th>
                        <th>Enrolled</th>
                        <th>Host group</th>
                        <th>Initial policy</th>
                        <th>Expires</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {matches
                        .slice(index * size, (index + 1) * size)
                        .map((i) => (
                          <tr key={i.id}>
                            <td>
                              <button
                                className="enrollment-link"
                                onClick={() => open(i, "detail")}
                              >
                                {i.name}
                              </button>
                              <small className="muted">
                                #{i.id} · {i.created_by} · {when(i.created)}
                              </small>
                            </td>
                            <td>
                              <Badge value={i.state} />
                            </td>
                            <td>
                              {i.uses} / {i.max_uses}
                            </td>
                            <td>{i.group_name || "Ungrouped"}</td>
                            <td>{policyName(i)}</td>
                            <td>{when(i.expires)}</td>
                            <td>
                              {i.state === "active" ? (
                                <button onClick={() => open(i, "revoke")}>
                                  Revoke token
                                </button>
                              ) : (
                                <button onClick={() => open(i, "detail")}>
                                  View devices
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              )}
              {matches.length > size && (
                <div className="actions pad">
                  <button disabled={!index} onClick={() => setPage(index - 1)}>
                    Previous
                  </button>
                  <span>
                    Page {index + 1} of {Math.ceil(matches.length / size)}
                  </span>
                  <button
                    disabled={(index + 1) * size >= matches.length}
                    onClick={() => setPage(index + 1)}
                  >
                    Next
                  </button>
                </div>
              )}
            </section>
          </>
        )}
      </div>
      {data && dialog === "create" && (
        <Issue
          close={close}
          command={data.command}
          origin={data.origin}
          reload={() => {
            setPage(0);
            setSearch("");
            filter("");
            reload();
          }}
        />
      )}
      {dialog === "detail" && active && (
        <Details
          error={error}
          invite={active}
          close={close}
          reload={reload}
          revoke={() => open(active, "revoke")}
        />
      )}
      {dialog === "revoke" && active && (
        <Revoke
          invite={active}
          close={close}
          revoked={(invite) => {
            close();
            setNotice(invite.name + " was revoked.");
            setData(
              (prev) =>
                prev && {
                  ...prev,
                  items: prev.items.map((i) =>
                    i.id === invite.id ? invite : i,
                  ),
                },
            );
            reload();
          }}
        />
      )}
    </div>
  );
}

export default function Enrollment({ user, demo }: PageProps) {
  return user.role === "admin" ? (
    <Console demo={demo} />
  ) : (
    <Empty>Only administrators can manage enrollment.</Empty>
  );
}
