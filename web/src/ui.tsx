import { useEffect, useRef, type ReactNode } from "react";
import { Inbox, X, LoaderCircle } from "lucide-react";

export type User = { username: string; role: string };
export type PageProps = {
  page: string;
  params: URLSearchParams;
  user: User;
  demo: boolean;
  go: (page: string, params?: Record<string, string>) => void;
};

export function Header({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children?: ReactNode;
}) {
  return (
    <header className="page-header toolbar">
      <div>
        <h1>{title}</h1>
        {subtitle && <p className="muted">{subtitle}</p>}
      </div>
      {children && <div className="row">{children}</div>}
    </header>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty-state">
      <Inbox size={25} />
      <div>{children}</div>
    </div>
  );
}
export function Loading() {
  return (
    <div className="empty-state" role="status">
      <LoaderCircle className="spin" size={22} />
      Loading…
    </div>
  );
}
export function Modal({
  title,
  children,
  onClose,
  width = 560,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  width?: number;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      style={{ width }}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      <div className="toolbar modal-head">
        <h2>{title}</h2>
        <button
          type="button"
          className="icon ghost"
          aria-label="Close"
          onClick={onClose}
        >
          <X />
        </button>
      </div>
      <div className="modal-body">{children}</div>
    </dialog>
  );
}

export function Badge({ value }: { value: string }) {
  const level = (value || "unknown").toLowerCase().replace(/[^a-z]/g, "");
  return (
    <span className={"badge b-" + level}>
      {(value || "Unknown").replaceAll("_", " ")}
    </span>
  );
}

export function when(iso?: string | null) {
  const d = iso ? new Date(iso) : null;
  return d && Number.isFinite(+d)
    ? d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      })
    : "—";
}

export function download(filename: string, text: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([text], { type: "application/octet-stream" }),
  );
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}

export async function api<T = any>(
  path: string,
  method = "GET",
  body?: any,
): Promise<T> {
  const response = await fetch("/api/v1" + path, {
    method,
    headers: method === "GET" ? {} : { "Content-Type": "application/json" },
    body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
  });
  const data =
    response.status === 204 ? null : await response.json().catch(() => null);
  if (!response.ok) {
    if (
      response.status === 401 &&
      !["/login", "/setup", "/password"].includes(path)
    )
      window.dispatchEvent(new Event("session-ended"));
    throw new Error(
      typeof data?.detail === "string"
        ? data.detail
        : "Request failed (" +
            response.status +
            "). Check the submitted values or try again.",
    );
  }
  return data;
}
export const roles: Record<string, string> = {
  admin: "Administrator",
  engineer: "Detection Engineer",
  analyst: "SOC Analyst",
  viewer: "Read Only",
  siem: "SIEM Integration",
};
