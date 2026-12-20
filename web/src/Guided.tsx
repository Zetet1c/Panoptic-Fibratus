import { useEffect, useState } from "react";
import { Check, Download, Monitor, Radio, ShieldCheck } from "lucide-react";
import { api, Badge, Loading, when } from "./ui";

type Pairing = {
  id: number;
  hostname: string;
  created: string;
  expires: string;
  state:
    | "pending"
    | "approved"
    | "registered"
    | "configured"
    | "failed"
    | "denied"
    | "expired"
    | "revoked";
  endpoint_id: number | null;
  error: string;
  checked: string | null;
  service: string | null;
  managed: boolean | null;
  last_seen: string | null;
};
type Pairings = {
  items: Pairing[];
  root_sha256: string;
  installer_sha256: string;
  kit_error: string;
};
type Group = { id: number; name: string };

function DownloadKit({ disabled }: { disabled: boolean }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function download() {
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/api/v1/enrollment-kit", {
        cache: "no-store",
      });
      if (!response.ok) {
        if (response.status === 401)
          window.dispatchEvent(new Event("session-ended"));
        const problem = await response.json().catch(() => null);
        throw new Error(
          typeof problem?.detail === "string"
            ? problem.detail
            : "Kit download failed (" +
                response.status +
                "). Please try again.",
        );
      }
      if (!response.headers.get("content-type")?.startsWith("application/zip"))
        throw new Error(
          "The portal did not return a ZIP file. Refresh and try again.",
        );
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await response.blob());
      link.download = "Panoptic-Enroll.zip";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <button
        className="primary"
        onClick={download}
        disabled={disabled || busy}
      >
        <Download /> {busy ? "Downloading…" : "Download Windows kit"}
      </button>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
    </>
  );
}

function Decision({
  item,
  groups,
  stale,
  reload,
}: {
  item: Pairing;
  groups?: Group[];
  stale: boolean;
  reload: () => void;
}) {
  const [code, setCode] = useState("");
  const [group, setGroup] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const locked = busy || stale;
  const canApprove =
    !locked &&
    code.length === 8 &&
    !!groups &&
    (!group || groups.some((g) => g.id === Number(group)));

  async function decide(action: "approve" | "deny") {
    if (locked || (action === "approve" && !canApprove)) return;
    setBusy(true);
    setError("");
    try {
      await api(
        "/pairings/" + item.id + "/" + action,
        "POST",
        action === "approve" ? { code, group_id: Number(group) || null } : {},
      );
      setCode("");
      // Keep both actions locked until the server confirms the new state.
      reload();
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <form
      className="pairing-form"
      aria-label={"Request #" + item.id + " for " + item.hostname}
      onSubmit={(e) => {
        e.preventDefault();
        void decide("approve");
      }}
    >
      <label>
        8-digit code
        <input
          className="mono"
          inputMode="numeric"
          autoComplete="off"
          required
          pattern="[0-9]{8}"
          placeholder="0000 0000"
          value={code}
          disabled={busy}
          onChange={(e) =>
            setCode(e.target.value.replace(/\D/g, "").slice(0, 8))
          }
        />
      </label>
      <label>
        Host group
        <select
          aria-label="Host group"
          value={group}
          disabled={busy || !groups}
          onChange={(e) => setGroup(e.target.value)}
        >
          <option value="">Ungrouped</option>
          {groups?.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <div className="row">
        <button className="primary" disabled={!canApprove}>
          <Check />
          Approve
        </button>
        <button type="button" disabled={locked} onClick={() => decide("deny")}>
          Deny
        </button>
      </div>
      {error && (
        <span className="error" role="alert">
          {error}
        </span>
      )}
    </form>
  );
}

function Progress({ item }: { item: Pairing }) {
  if (item.state === "approved")
    return (
      <span className="muted">
        Keep setup open on Windows. Waiting for registration.
      </span>
    );
  if (!item.endpoint_id)
    return (
      <span className="muted">
        Run the installer again to request a new code.
      </span>
    );
  return (
    <div className="pairing-progress">
      <div>
        <small>Last check-in</small>
        {item.checked ? when(item.checked) : "Waiting for check-in"}
      </div>
      <div>
        <small>Service</small>
        {item.service || "No report"}
        {item.managed != null && (item.managed ? " · Managed" : " · One-time")}
      </div>
      <div>
        <small>Latest receipt</small>
        {item.last_seen ? (
          <a href={"#telemetry?endpoint=" + item.endpoint_id}>
            {when(item.last_seen)}
          </a>
        ) : (
          "No detections yet · Optional"
        )}
      </div>
    </div>
  );
}

export default function Guided({
  origin,
  version,
  tick,
  reload,
}: {
  origin: string;
  version: string;
  tick: number;
  reload: () => void;
}) {
  const [data, setData] = useState<Pairings>();
  const [groups, setGroups] = useState<Group[]>();
  const [groupError, setGroupError] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    let timer: number;
    async function poll() {
      try {
        const list = await api<Pairings>("/pairings");
        if (active) {
          setData(list);
          setError("");
        }
      } catch (err) {
        if (active) setError((err as Error).message);
      } finally {
        if (active) timer = window.setTimeout(poll, 4000);
      }
    }
    void poll();
    api<{ items: Group[] }>("/groups")
      .then((catalog) => {
        if (active) {
          setGroups(catalog.items);
          setGroupError("");
        }
      })
      .catch((err) => {
        if (active) {
          setGroups(undefined);
          setGroupError(err.message);
        }
      });
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [tick]);

  return (
    <>
      {error && (
        <p role="alert" className="error">
          {error} Enrollment requests may be outdated. Retrying automatically.
        </p>
      )}
      {!data && !error && <Loading />}
      {data && (
        <>
          <section className="panel pairing-setup">
            <div className="enrollment-steps">
              <div>
                <h2>
                  <span>1</span>Get the kit
                </h2>
                <p>
                  Save this ZIP from the trusted admin portal to your Windows
                  x64 device. It includes the unsigned installer and your portal
                  settings.
                </p>
                <DownloadKit disabled={!!error || !!data.kit_error} />
              </div>
              <div>
                <h2>
                  <span>2</span>Run on Windows
                </h2>
                <p>
                  Choose <strong>Extract All</strong>. Keep both files together.
                  Double-click <strong>Panoptic-Enroll.exe</strong> and approve
                  the Windows administrator prompt.
                </p>
                <p>
                  Confirm the portal address below.
                  {data.root_sha256 &&
                    " If asked to trust a root certificate for this computer, first match its entire fingerprint."}
                </p>
              </div>
              <div>
                <h2>
                  <span>3</span>Approve here
                </h2>
                <p>
                  Match the hostname and request number shown on Windows, then
                  enter the 8-digit code. Only approve requests you started.
                </p>
                <p>
                  Choose managed rules on Windows to schedule a task that checks
                  in and updates rules every five minutes.
                </p>
              </div>
            </div>
            {data.kit_error && (
              <p className="error pad" role="alert">
                {data.kit_error}
              </p>
            )}
            <div className="pairing-verify">
              <ShieldCheck />
              <div>
                <div className="row">
                  <strong>Portal</strong> <code>{origin}</code>
                </div>
                {data.root_sha256 && (
                  <div className="row">
                    <span>Caddy root file SHA-256</span>{" "}
                    <code>{data.root_sha256}</code>
                  </div>
                )}
              </div>
              <details>
                <summary>Kit details</summary>
                <p>Fibratus {version} · The kit contains no credentials.</p>
                <p>
                  Extract Panoptic-Enroll.exe and panoptic.json into the same
                  folder.
                </p>
                <p>
                  Installer SHA-256 <code>{data.installer_sha256}</code>
                </p>
              </details>
            </div>
          </section>
          <section className="panel">
            <div className="toolbar pad">
              <h2>Enrollment requests</h2>
              {!error && (
                <span className="row small">
                  <Radio /> Updates every 4 seconds
                </span>
              )}
            </div>
            {groupError && (
              <p className="error pad" role="alert">
                {groupError} Refresh to load host groups before approval.
              </p>
            )}
            {!data.items.length && (
              <div className="empty-state pairing-empty">
                <Monitor size={28} />
                <h3>Waiting for a Windows device</h3>
                <p>
                  Keep this page open. Requests appear here when the installer
                  displays a code.
                </p>
              </div>
            )}
            {data.items.map((item) => (
              <article className="pairing-request toolbar pad" key={item.id}>
                <div>
                  <div className="row">
                    <h3>
                      {item.endpoint_id ? (
                        <a href={"#endpoints?id=" + item.endpoint_id}>
                          {item.hostname}
                        </a>
                      ) : (
                        item.hostname
                      )}
                    </h3>
                    <span className="mono">Request #{item.id}</span>
                    <Badge value={item.state} />
                  </div>
                  <small className="muted">
                    Requested {when(item.created)}
                    {(item.state === "pending" || item.state === "approved") &&
                      " · Expires " + when(item.expires)}
                  </small>
                  {item.error && <p className="error">{item.error}</p>}
                </div>
                {item.state === "pending" ? (
                  <Decision
                    item={item}
                    groups={groups}
                    stale={!!error}
                    reload={reload}
                  />
                ) : (
                  <Progress item={item} />
                )}
              </article>
            ))}
          </section>
        </>
      )}
    </>
  );
}
