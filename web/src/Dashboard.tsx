import { useState, useEffect } from "react";
import {
  AreaChart,
  Area,
  CartesianGrid,
  Tooltip,
  XAxis,
  YAxis,
  ResponsiveContainer,
} from "recharts";
import {
  ArrowUpRight,
  ArrowRight,
  Monitor,
  ShieldAlert,
  TriangleAlert,
  Activity,
  RefreshCw,
  Clock3,
  Plus,
  ChevronDown,
} from "lucide-react";
import { api, Header, Badge, Empty, Loading, when, type PageProps } from "./ui";
import "./dashboard.css";

type Bucket = { timestamp: string; alerts: number; events: number };
type Count = { id?: number; name: string; count: number };
type Stats = {
  endpoints: number;
  active: number;
  running: number;
  stale: number;
  unknown: number;
  degraded: number;
  alerts: number;
  critical: number;
  high: number;
  events: number;
  failures: number;
  trend: Bucket[];
  severity: Count[];
  hosts: Count[];
  rules: Count[];
  tactics: Count[];
  recent: {
    id: number;
    timestamp: string;
    severity: string;
    hostname: string;
    name: string;
    status: string;
  }[];
};
const colors: Record<string, string> = {
  critical: "#ff657e",
  high: "#ff995f",
  medium: "#f2c55c",
  low: "#6ca7ff",
  informational: "#57cdcf",
  unknown: "#86889d",
};
const fmt = (n: number) => n.toLocaleString();
const periods = new Map([
  [1, "Last hour"],
  [6, "Last 6 hours"],
  [24, "Last 24 hours"],
  [168, "Last 7 days"],
  [720, "Last 30 days"],
]);

function Donut({
  data,
  total,
  select,
}: {
  data: Count[];
  total: number;
  select: (name: string) => void;
}) {
  const items = Object.keys(colors)
    .map((name) => ({
      name,
      count: data.find((s) => s.name === name)?.count || 0,
    }))
    .filter((v) => v.count || !["informational", "unknown"].includes(v.name));
  let offset = 0;
  return (
    <div className="donut-wrap">
      <div className="donut">
        <svg
          viewBox="0 0 120 120"
          role="img"
          aria-label="Severity distribution"
        >
          <circle
            cx="60"
            cy="60"
            r="52"
            fill="none"
            stroke="var(--border)"
            strokeWidth="13"
          />
          {items.map(({ name, count }) => {
            const len = total ? (count / total) * 100 : 0;
            const start = offset;
            offset += len;
            if (!len) return null;
            return (
              <circle
                key={name}
                cx="60"
                cy="60"
                r="52"
                fill="none"
                stroke={colors[name]}
                strokeWidth="13"
                strokeDasharray={Math.max(len - 0.55, len * 0.8) + " 100"}
                pathLength="100"
                transform="rotate(-90 60 60)"
                strokeDashoffset={-start}
                onClick={() => select(name)}
              >
                <title>
                  {name} · {fmt(count)}
                </title>
              </circle>
            );
          })}
        </svg>
        <div>
          <b>{fmt(total)}</b>
          <div className="muted">Total</div>
        </div>
      </div>
      <div className="donut-items">
        {items.map(({ name, count }) => (
          <button className="ghost" key={name} onClick={() => select(name)}>
            <i style={{ background: colors[name] }} />
            {name}
            <b>{fmt(count)}</b>
            <small>{total ? Math.round((100 * count) / total) : 0}%</small>
          </button>
        ))}
      </div>
    </div>
  );
}

function Ranking({
  items,
  title,
  select,
}: {
  items: Count[];
  title: string;
  select: (d: Count) => void;
}) {
  return (
    <section className="panel pad">
      <h2>{title}</h2>
      {!items.length ? (
        <Empty>No detections in this range.</Empty>
      ) : (
        <div className="ranking">
          {items.slice(0, 5).map((item, i) => (
            <button
              className="ghost"
              title={item.name}
              key={i}
              onClick={() => select(item)}
            >
              <span>{item.name || "Unmapped"}</span>
              <b>{fmt(item.count)}</b>
              <i>
                <span
                  style={{ width: (100 * item.count) / items[0].count + "%" }}
                />
              </i>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

export default function Dashboard({ go, user }: PageProps) {
  const [period, setPeriod] = useState(24),
    [end, setEnd] = useState(Date.now),
    [mode, setMode] = useState<"alerts" | "events">("alerts"),
    [error, setError] = useState(""),
    [d, setData] = useState<Stats>();
  const from = new Date(end - period * 3600000).toISOString(),
    to = new Date(end).toISOString();
  const range = { from, to };
  useEffect(() => {
    let live = true;
    setError("");
    setData(undefined);
    api<Stats>("/dashboard?since=" + from + "&until=" + to)
      .then((data) => {
        if (live) setData(data);
      })
      .catch((e) => {
        if (live) setError(e.message);
      });
    return () => {
      live = false;
    };
  }, [from, to]);
  const drill = (filter: Record<string, string> = {}) =>
    go("alerts", { ...range, ...filter });
  const tick = (s: string) =>
    new Date(s).toLocaleString(
      undefined,
      period > 24
        ? {
            month: "short",
            day: "numeric",
            ...(period <= 168 ? { hour: "numeric", hour12: false } : {}),
          }
        : { hour: "2-digit", minute: "2-digit", hour12: false },
    );
  const line = mode === "alerts" ? "#a286ff" : "#50cdbb";
  return (
    <>
      <Header title="Dashboard">
        <label className="range">
          <Clock3 />
          <select
            aria-label="Time range"
            value={period}
            onChange={(e) => {
              setPeriod(Number(e.target.value));
              setEnd(Date.now());
            }}
          >
            {[...periods].map(([v, label]) => (
              <option key={v} value={v}>
                {label}
              </option>
            ))}
          </select>
          <ChevronDown size={14} />
        </label>
        <button
          className="refresh"
          aria-label="Refresh dashboard"
          title="Refresh dashboard"
          onClick={() => setEnd(Date.now())}
        >
          <RefreshCw />
        </button>
        {user.role === "admin" && (
          <button className="primary" onClick={() => go("enrollment")}>
            <Plus />
            Enroll sensor
          </button>
        )}
      </Header>
      {error ? (
        <div className="error">{error}</div>
      ) : !d ? (
        <Loading />
      ) : (
        <div className="stack">
          {!d.endpoints && (
            <div className="panel pad toolbar">
              <div>
                <h2>Connect your first Windows endpoint</h2>
                <p className="muted">
                  An administrator can download the Windows kit and approve the
                  device in Sensor enrollment. Check the service report even
                  before the first detection.
                </p>
              </div>
              <a href="/guide/ENROLLMENT.md" target="_blank" rel="noreferrer">
                Onboarding guide ↗
              </a>
            </div>
          )}
          <div className="metrics">
            <button className="panel metric" onClick={() => go("endpoints")}>
              <span>
                <Monitor />
                Total endpoints
              </span>
              <strong>{fmt(d.endpoints)}</strong>
              <small>
                <b style={{ color: "var(--green)" }}>
                  {fmt(d.running)} running
                </b>{" "}
                · {fmt(d.active)} sent data in 24h
              </small>
              <ArrowUpRight />
            </button>
            <button className="panel metric violet" onClick={() => drill()}>
              <span>
                <ShieldAlert />
                Detections
              </span>
              <strong>{fmt(d.alerts)}</strong>
              <small>
                <b style={{ color: "var(--orange)" }}>{fmt(d.high)} high</b>{" "}
                severity
              </small>
              <ArrowUpRight />
            </button>
            <button
              className="panel metric red"
              onClick={() => drill({ severity: "critical" })}
            >
              <span>
                <TriangleAlert />
                Critical detections
              </span>
              <strong>{fmt(d.critical)}</strong>
              <small>
                {d.alerts ? ((100 * d.critical) / d.alerts).toFixed(1) : 0}% of
                detections
              </small>
              <ArrowUpRight />
            </button>
            <button
              className="panel metric teal"
              onClick={() => go("events", range)}
            >
              <span>
                <Activity />
                Events ingested
              </span>
              <strong>{fmt(d.events)}</strong>
              <small>{fmt(d.failures)} ingestion failures</small>
              <ArrowUpRight />
            </button>
          </div>
          <div className="dash-charts">
            <section className="panel pad">
              <div className="toolbar">
                <h2>
                  {mode === "alerts" ? "Detection trend" : "Event volume"}
                </h2>
                <div className="switcher">
                  <button
                    aria-pressed={mode === "alerts"}
                    onClick={() => setMode("alerts")}
                  >
                    Detections
                  </button>
                  <button
                    aria-pressed={mode === "events"}
                    onClick={() => setMode("events")}
                  >
                    Events
                  </button>
                </div>
              </div>
              <div className="plot">
                {!d[mode] ? (
                  <Empty>
                    No {mode === "alerts" ? "detections" : "events"} in this
                    range.
                  </Empty>
                ) : (
                  <ResponsiveContainer minWidth={0} width="100%" height={198}>
                    <AreaChart
                      data={d.trend}
                      margin={{ left: 0, right: 20, top: 12, bottom: 0 }}
                      onClick={(point) => {
                        if (point.activeTooltipIndex == null) return;
                        const i = Number(point.activeTooltipIndex);
                        const start = d.trend[i]?.timestamp;
                        if (start)
                          go(mode, {
                            from: start,
                            to: d.trend[i + 1]?.timestamp || to,
                          });
                      }}
                    >
                      <defs>
                        <linearGradient id="trend" x1="0" x2="0" y1="0" y2="1">
                          <stop
                            offset="0%"
                            stopColor={line}
                            stopOpacity=".33"
                          />
                          <stop
                            offset="100%"
                            stopColor={line}
                            stopOpacity=".015"
                          />
                        </linearGradient>
                      </defs>
                      <CartesianGrid
                        vertical={false}
                        strokeDasharray="3 4"
                        stroke="#343441"
                      />
                      <XAxis
                        dataKey="timestamp"
                        tickFormatter={tick}
                        minTickGap={24}
                        tickLine={false}
                        axisLine={false}
                        tickMargin={10}
                        tick={{ fill: "#999db3", fontSize: 11 }}
                      />
                      <YAxis
                        allowDecimals={false}
                        width={38}
                        tickLine={false}
                        axisLine={false}
                        tick={{ fill: "#999db3", fontSize: 11 }}
                      />
                      <Tooltip
                        labelFormatter={(v) => when(String(v))}
                        contentStyle={{
                          background: "#1b1d28",
                          borderColor: "#373949",
                          borderRadius: 8,
                          fontSize: 12,
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey={mode}
                        name={mode === "alerts" ? "Detections" : "Events"}
                        isAnimationActive={false}
                        stroke={line}
                        strokeWidth={2.5}
                        fill="url(#trend)"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </section>
            <section className="panel pad">
              <h2>Detections by severity</h2>
              <Donut
                total={d.alerts}
                data={d.severity}
                select={(severity) => drill({ severity })}
              />
            </section>
          </div>
          <section className="panel">
            <div className="toolbar recent-head">
              <h2>Recent detections</h2>
              <button className="ghost" onClick={() => drill()}>
                View all <ArrowRight size={14} />
              </button>
            </div>
            {!d.recent.length ? (
              <Empty>No detections in this range.</Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Severity</th>
                      <th>Detection</th>
                      <th>Endpoint</th>
                      <th>Status</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {d.recent.slice(0, 6).map((row) => (
                      <tr
                        key={row.id}
                        className="clickable"
                        onClick={() => drill({ id: String(row.id) })}
                      >
                        <td className="muted">{when(row.timestamp)}</td>
                        <td>
                          <Badge value={row.severity} />
                        </td>
                        <td>
                          <a
                            href={"#alerts?id=" + row.id}
                            onClick={(e) => e.stopPropagation()}
                            className="det-name"
                          >
                            {row.name}
                          </a>
                        </td>
                        <td>{row.hostname}</td>
                        <td>
                          <Badge value={row.status} />
                        </td>
                        <td className="muted">
                          <ArrowUpRight size={14} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          <div className="dash-ranks">
            <Ranking
              items={d.hosts}
              title="Endpoints by detections"
              select={(v) => drill({ endpoint: String(v.id) })}
            />
            <Ranking
              items={d.rules}
              title="Most triggered rules"
              select={(v) => drill({ name: v.name })}
            />
            <Ranking
              items={d.tactics}
              title="ATT&CK tactics"
              select={(v) => drill({ tactic: v.name })}
            />
          </div>
          <section className="panel pad toolbar">
            <div>
              <h2>Sensor health</h2>
              <p className="muted">
                Service reports expire after 15 minutes. Traffic is tracked
                separately.
              </p>
            </div>
            <div className="row">
              {["Running", "Degraded", "Stale", "Unknown"].map((health, i) => (
                <button
                  key={health}
                  className="ghost"
                  onClick={() => go("sensors", { health })}
                >
                  <Badge value={health} />
                  {[d.running, d.degraded, d.stale, d.unknown][i]}
                </button>
              ))}
            </div>
          </section>
        </div>
      )}
    </>
  );
}
