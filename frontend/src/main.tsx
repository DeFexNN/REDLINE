import { PreparationPanel, PreparedKnowledge } from "./PreparationPanel";
import React, { useState, useEffect, useRef } from "react";
import { createRoot } from "react-dom/client";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { create } from "zustand";
import Editor, { DiffEditor, loader } from "@monaco-editor/react";
import * as monaco from "monaco-editor/esm/vs/editor/editor.api";
import "monaco-editor/esm/vs/basic-languages/python/python.contribution";
import "monaco-editor/esm/vs/basic-languages/go/go.contribution";
import "monaco-editor/esm/vs/basic-languages/shell/shell.contribution";
import "monaco-editor/esm/vs/basic-languages/markdown/markdown.contribution";
import "monaco-editor/esm/vs/language/json/monaco.contribution";
import "monaco-editor/esm/vs/language/typescript/monaco.contribution";
import JsonWorker from "monaco-editor/esm/vs/language/json/json.worker?worker";
import TsWorker from "monaco-editor/esm/vs/language/typescript/ts.worker?worker";
import EditorWorker from "monaco-editor/esm/vs/editor/editor.worker?worker";
import {
  ReactFlow,
  Background,
  Controls,
  addEdge,
  applyNodeChanges,
  applyEdgeChanges,
  type Node,
  type Edge,
  Handle,
  Position,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";
import {
  Activity,
  Code2,
  Workflow,
  Flag,
  Shield,
  Network,
  GitPullRequest,
  ChartNoAxesCombined,
  Clock3,
  Users,
  BookOpen,
  Settings,
  Search,
  Command,
  Play,
  Square,
  Plus,
  ChevronRight,
  ArrowUpRight,
  TerminalSquare,
  Save,
  Radio,
  TriangleAlert,
  Download,
  Upload,
  GitCommitHorizontal,
  RotateCcw,
  LogOut,
  X,
  Check,
  FileCode,
  Maximize2,
  CheckCheck,
  Copy,
} from "lucide-react";
import { api, download, type Doc } from "./api";
import "./style.css";
import { GameDaySetup } from "./GameDaySetup";
import { AutomationFleet } from "./AutomationFleet";
import { NoteExtras, RoleManager, SSHKeyVault } from "./CollaborationExtras";
import { Comments } from "./OperatorPanels";
import { ScriptStudio } from "./ScriptStudio";
import { OperatorWorkspace } from "./OperatorWorkspace";
import {
  qc,
  toastGlobal,
  setToastHandler,
  action,
  Badge,
  Button,
  Section,
  Empty,
  useDocs,
} from "./ui";
import { DefensePanel, PatchPanel, AssistantPanel } from "./OperatorPanels";
(self as any).MonacoEnvironment = {
  getWorker: (_: string, label: string) =>
    label === "json"
      ? new JsonWorker()
      : ["typescript", "javascript"].includes(label)
        ? new TsWorker()
        : new EditorWorker(),
};
loader.config({ monaco });
const nav = [
  ["Overview", Activity],
  ["Script Studio", Code2],
  ["Workflows", Workflow],
  ["Flag Manager", Flag],
  ["Defense Center", Shield],
  ["Traffic Analysis", Network],
  ["Patch Manager", GitPullRequest],
  ["SLA Monitor", ChartNoAxesCombined],
  ["Task Scheduler", Clock3],
  ["Team", Users],
  ["Knowledge Base", BookOpen],
  ["Settings", Settings],
  ["Оператор", CheckCheck],
] as const;
const useWorkspace = create<{ page: number; setPage: (p: number) => void }>(
  (set) => ({
    page: Number(localStorage.getItem("adcc.page") || 12),
    setPage: (page) => {
      localStorage.setItem("adcc.page", String(page));
      set({ page });
    },
  }),
);
const fmtTime = (n: number) =>
  `${String(Math.floor(Math.max(0, n) / 60)).padStart(2, "0")}:${String(Math.floor(Math.max(0, n) % 60)).padStart(2, "0")}`;
const stamp = (t: number) => new Date(t * 1000).toLocaleTimeString("uk-UA");
function App() {
  const [me, setMe] = useState<any>(undefined),
    [data, setData] = useState<any>(null),
    [connected, setConnected] = useState(false),
    [palette, setPalette] = useState(false),
    [search, setSearch] = useState(""),
    [toast, setToast] = useState("");
  const { page, setPage } = useWorkspace();
  const socket = useRef<WebSocket | null>(null);
  const lastEvent = useRef<number | null>(null);
  useEffect(() => {
    setToastHandler(setToast);
    api("/me")
      .then(setMe)
      .catch(() => setMe(null));
  }, []);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(""), 6000);
    return () => clearTimeout(t);
  }, [toast]);
  useEffect(() => {
    const fn = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "k") {
        e.preventDefault();
        setPalette((v) => !v);
      }
      if (e.key === "Escape") setPalette(false);
    };
    window.addEventListener("keydown", fn);
    return () => window.removeEventListener("keydown", fn);
  }, []);
  useEffect(() => {
    if (!me) return;
    let closed = false,
      t: ReturnType<typeof setTimeout>;
    const connect = () => {
      const ws = new WebSocket(
        `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`,
      );
      socket.current = ws;
      ws.onopen = () => setConnected(true);
      ws.onmessage = (e) => {
        const value = JSON.parse(e.data);
        if (lastEvent.current !== null) {
          const alert = value.events?.find(
            (item: any) =>
              item.id > lastEvent.current! &&
              (item.level === "error" || item.action === "notification"),
          );
          if (alert) toastGlobal(alert.action + ": " + alert.message);
        }
        lastEvent.current = value.events?.[0]?.id || lastEvent.current || 0;
        setData(value);
      };
      ws.onclose = () => {
        setConnected(false);
        if (!closed) t = setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      closed = true;
      clearTimeout(t);
      socket.current?.close();
    };
  }, [me]);
  const select = (p: number) => {
    setPage(p);
    setPalette(false);
    setSearch("");
  };
  useEffect(() => {
    const handler = (event: Event) => {
      const value = (event as CustomEvent).detail;
      select(value.page);
      if (value.anchor)
        setTimeout(
          () =>
            document
              .getElementById(value.anchor)
              ?.scrollIntoView({ behavior: "smooth" }),
          150,
        );
    };
    window.addEventListener("adcc:navigate", handler);
    return () => window.removeEventListener("adcc:navigate", handler);
  }, []);
  if (me === undefined)
    return <div className="loading">REDLINE / CONNECTING</div>;
  if (!me) return <Login onLogin={setMe} />;
  const props = {
    data: data || {
      services: [],
      events: [],
      runs: [],
      flags: {},
      clock: {},
      api: {},
    },
    me,
    socket,
  };
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">
            R<span>/</span>
          </span>
          <div>
            REDLINE<small>ATTACK–DEFENSE SYSTEM</small>
          </div>
        </div>
        <div className="workspace-label">
          WORKSPACE <span>01</span>
        </div>
        <nav>
          {nav.map(([name, Icon], i) => (
            <button
              key={name}
              className={page === i ? "selected" : ""}
              onClick={() => select(i)}
            >
              <span className="nav-num">{String(i + 1).padStart(2, "0")}</span>
              <Icon size={16} />
              <span>{name}</span>
              {i === 3 && !!props.data.flags.New && (
                <b className="nav-count">{props.data.flags.New}</b>
              )}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="scope-note">
            <Shield size={14} />
            <span>
              DEFAULT DENY<small>Explicit game scope only</small>
            </span>
          </div>
          <div className="identity">
            <div className="avatar">{me.name.slice(0, 2).toUpperCase()}</div>
            <div>
              {me.name}
              <small>{me.role}</small>
            </div>
            <button
              title="Sign out"
              onClick={() =>
                action(async () => {
                  await api("/logout", "POST");
                  setMe(null);
                })
              }
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>
      <div className="shell">
        <header className="topbar">
          <div className="breadcrumb">
            COMMAND CENTER <ChevronRight size={13} />
            <strong>{nav[page]?.[0] || "Overview"}</strong>
          </div>
          <div className="top-actions">
            <Button onClick={() => select(12)}>Режим оператора</Button>
            <span className={"connection " + (connected ? "online" : "")}>
              <i />
              {connected ? "LIVE SYNC" : "RECONNECTING"}
            </span>
            <button className="search-btn" onClick={() => setPalette(true)}>
              <Search size={14} />
              Search workspace<kbd>Ctrl K</kbd>
            </button>
            <Button
              kind="danger-outline"
              onClick={() =>
                action(
                  () => api("/emergency", "POST"),
                  "Emergency Stop activated",
                )
              }
            >
              <Square size={11} fill="currentColor" />
              STOP ALL
            </Button>
          </div>
        </header>
        {props.data.emergency && (
          <div className="emergency-banner">
            EMERGENCY STOP ACTIVE — execution, scheduler and outbound requests
            paused
            <Button
              onClick={() =>
                action(() => api("/resume", "POST"), "Operations resumed")
              }
            >
              Resume
            </Button>
          </div>
        )}
        <main>
          <div className="page-heading">
            <div>
              <div className="eyebrow">
                UKRAINE CTF 2026 <span>/</span> TEAM OPERATIONS
              </div>
              <h1>
                {nav[page]?.[0] || "Overview"}
                <span className="title-dot">.</span>
              </h1>
              <p>
                {
                  [
                    "Your competition, in one operational picture.",
                    "Build, verify, run. Every execution isolated.",
                    "Connect your tools into repeatable operations.",
                    "A single inbox. Controlled, deduplicated submission.",
                    "Watch service health without changing game behavior.",
                    "Inspect local captures. Understand what reached your services.",
                    "Versioned changes. Test before you apply.",
                    "Availability is a multiplier. Keep it visible.",
                    "Run the right task at the right round.",
                    "Shared responsibility. Clear ownership.",
                    "Keep findings close to the work.",
                    "Define boundaries before connecting.",
                  ][page]
                }
              </p>
            </div>
            <div className="heading-right">
              <span className="date">09 DEC 2026</span>
              <Badge>LIVE · SCOPE CONTROLLED</Badge>
            </div>
          </div>
          {page === 0 && <Overview {...props} select={select} />}
          {page === 12 && <OperatorWorkspace {...props} />}
          {page === 1 && (
            <>
              <PreparationPanel />
              <ScriptStudio {...props} />
            </>
          )}
          {page === 2 && <WorkflowStudio />}
          {page === 3 && <Flags data={props.data} />}
          {page === 4 && <DefensePanel data={props.data} />}
          {page === 5 && <Traffic />}
          {page === 6 && <PatchPanel />}
          {page === 7 && <SLA data={props.data} />}
          {page === 8 && <Scheduler />}
          {page === 9 && <Team />}
          {page === 10 && (
            <>
              <PreparedKnowledge />
              <Knowledge />
            </>
          )}
          {page === 11 && <SettingsPage data={props.data} />}
        </main>
        <footer>
          <span>
            <i className="red-square" />
            REDLINE <b>v0.1.0</b>
          </span>
          <span>
            LOCAL FIRST <span className="footer-sep">/</span> OFFICIAL SLA ≠
            LOCAL HEALTH
          </span>
          <span>
            {connected
              ? "WEBSOCKET CONNECTED"
              : "CONNECTION LOST · VALUES MAY BE STALE"}
          </span>
        </footer>
      </div>
      {toast && (
        <div role="status" className="toast">
          <TriangleAlert size={16} />
          <span>{toast}</span>
          <button onClick={() => setToast("")}>
            <X size={14} />
          </button>
        </div>
      )}
      {palette && (
        <div className="modal-backdrop" onClick={() => setPalette(false)}>
          <div className="palette" onClick={(e) => e.stopPropagation()}>
            <div className="palette-input">
              <Search size={18} />
              <input
                autoFocus
                placeholder="Go to a module or search saved notes…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <kbd>ESC</kbd>
            </div>
            {nav
              .filter(([name]) =>
                name.toLowerCase().includes(search.toLowerCase()),
              )
              .map(([name, Icon]) => (
                <button
                  key={name}
                  onClick={() => select(nav.findIndex((n) => n[0] === name))}
                >
                  <Icon size={17} />
                  {name}
                  <ChevronRight size={14} />
                </button>
              ))}
            <PaletteNotes query={search} select={select} />
          </div>
        </div>
      )}
    </div>
  );
}
function Login({ onLogin }: any) {
  const [name, setName] = useState("captain"),
    [password, setPassword] = useState(""),
    [error, setError] = useState("");
  return (
    <div className="login">
      <div className="login-art">
        <span className="eyebrow">UKRAINE CTF 2026 / OPERATIONS</span>
        <h1>
          STAY
          <br />
          ON THE
          <br />
          <em>REDLINE.</em>
        </h1>
        <p>
          Attack–Defense Command Center
          <br />
          Local. Controlled. Always in scope.
        </p>
        <div className="login-grid" />
      </div>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          try {
            onLogin(await api("/login", "POST", { name, password }));
          } catch (e) {
            setError((e as Error).message);
          }
        }}
      >
        <span className="eyebrow">TEAM ACCESS / 01</span>
        <h2>Enter the workspace</h2>
        <p>Use your local team account.</p>
        <label>
          Operator
          <input
            autoComplete="username"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          Password
          <input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        {error && <p className="red">{error}</p>}
        <Button type="submit" kind="primary">
          Connect to command center <ArrowUpRight size={15} />
        </Button>
        <small>
          First launch: read data/bootstrap-password on the server,
          <br />
          or set CENTER_ADMIN_PASSWORD before starting.
        </small>
      </form>
    </div>
  );
}
function PaletteNotes({ query, select }: any) {
  const { data: results = [] } = useQuery<any[]>({
    queryKey: ["search", query],
    queryFn: () => api("/search?q=" + encodeURIComponent(query)),
    enabled: query.length >= 2,
  });
  const pages: any = {
    scripts: 1,
    workflows: 2,
    services: 4,
    patches: 6,
    tasks: 9,
    notes: 10,
    handbook: 10,
  };
  return results.slice(0, 10).map((result) => (
    <button key={result.id} onClick={() => select(pages[result.kind])}>
      <Search size={16} />
      <span>
        {result.name}
        <small className="search-result-type">{result.kind}</small>
      </span>
      <ChevronRight size={14} />
    </button>
  ));
}
function Overview({ data, select }: any) {
  const accepted = data.flags.Accepted || 0,
    rejected = data.flags.Rejected || 0,
    issues = data.services.filter(
      (s: any) => (s.official?.state || s.local?.state) === "DOWN",
    ).length;
  return (
    <>
      <div className="round-strip">
        <div>
          <span className="signal-bars">▂▄▆</span>
          <div>
            <small>CURRENT ROUND</small>
            <strong>{String(data.clock.round || 0).padStart(3, "0")}</strong>
          </div>
        </div>
        <div className="round-next">
          <small>NEXT ROUND IN</small>
          <strong>{fmtTime(data.clock.remaining || 0)}</strong>
          <div className="progress">
            <i
              style={{
                width: `${Math.min(100, ((data.clock.remaining || 0) / (data.clock.round_seconds || 300)) * 100)}%`,
              }}
            />
          </div>
        </div>
        <div>
          <small>COMPETITION ELAPSED</small>
          <strong className="smaller">
            {fmtTime(data.clock.elapsed || 0)}
          </strong>
        </div>
        <div>
          <small>GAME API</small>
          <strong
            className={"api-state " + (data.api.connected ? "green" : "amber")}
          >
            <i />
            {data.api.connected ? "CONNECTED" : "NOT CONNECTED"}
          </strong>
        </div>
        <div className="round-status">
          <Badge tone={data.clock.running ? "green" : "muted"}>
            {data.clock.running
              ? "ROUND ACTIVE"
              : data.clock.finished
                ? "FINISHED"
                : "AWAITING START"}
          </Badge>
        </div>
      </div>
      <div className="stat-grid">
        <Stat
          label="TEAM SCORE"
          value={data.scoreboard?.score?.toLocaleString() ?? "—"}
          detail={
            data.scoreboard
              ? "Latest checker result"
              : "No official result received"
          }
          icon={Activity}
        />
        <Stat
          label="RANKING"
          value={data.scoreboard ? "#" + data.scoreboard.rank : "—"}
          detail="Official ranking"
          icon={ChartNoAxesCombined}
        />
        <Stat
          label="ACCEPTED FLAGS"
          value={accepted}
          detail={`${rejected} rejected · ${data.flags.New || 0} in inbox`}
          icon={Flag}
        />
        <Stat
          label="ACTIVE AUTOMATIONS"
          value={(data.active_runs || 0) + (data.active_workflows || 0)}
          detail={`${issues} service alerts · ${data.runs.filter((r: any) => r.status === "Failed").length} recent failures`}
          icon={Workflow}
        />
      </div>
      <div className="overview-grid">
        <Section
          label="SERVICE STATUS"
          aside={
            <button className="text-btn" onClick={() => select(4)}>
              Defense center <ArrowUpRight size={13} />
            </button>
          }
        >
          <ServicesTable data={data} />
        </Section>
        <Section
          label="SLA / ROUND HISTORY"
          aside={<Badge tone="muted">OFFICIAL CHECKER</Badge>}
        >
          <SLAChart />
        </Section>
      </div>
      <div className="overview-bottom">
        <Section
          label="EXECUTION STREAM"
          aside={
            <button className="text-btn" onClick={() => select(1)}>
              Open studio <ArrowUpRight size={13} />
            </button>
          }
        >
          {data.runs.length ? (
            <div className="run-list">
              {data.runs.slice(0, 5).map((r: any) => (
                <div key={r.id}>
                  <span className="mono dim">
                    #{String(r.id).padStart(3, "0")}
                  </span>
                  <Code2 size={14} />
                  <span>Script {r.document_id}</span>
                  <small>{stamp(r.started)}</small>
                  <Badge
                    tone={
                      r.status === "Succeeded"
                        ? "green"
                        : r.status === "Running"
                          ? "amber"
                          : r.status === "Failed"
                            ? "red"
                            : "muted"
                    }
                  >
                    {r.status}
                  </Badge>
                </div>
              ))}
            </div>
          ) : (
            <Empty>
              No executions yet. Save and run a script in Script Studio.
            </Empty>
          )}
        </Section>
        <Section
          label="LIVE EVENT LOG"
          aside={
            <span className="live-label">
              <i />
              STREAMING
            </span>
          }
        >
          <EventList events={data.events.slice(0, 6)} />
        </Section>
      </div>
      <div className="operations-note">
        <Shield size={16} />
        <div>
          <strong>Scope is a boundary, not a suggestion.</strong>
          <span>
            Outbound connections require an explicit address, origin and rate
            budget. Script workers use the scoped SDK gateway.
          </span>
        </div>
        <button className="text-btn" onClick={() => select(11)}>
          Review scope <ArrowUpRight size={15} />
        </button>
      </div>
    </>
  );
}
function Stat({ label, value, detail, icon: Icon }: any) {
  return (
    <div className="stat">
      <div>
        <small>{label}</small>
        <Icon size={16} />
      </div>
      <strong>{value}</strong>
      <p>{detail}</p>
      <span className="stat-corner" />
    </div>
  );
}
function ServicesTable({ data }: any) {
  return data.services.length ? (
    <table>
      <thead>
        <tr>
          <th>SERVICE / OWNER</th>
          <th>STATE</th>
          <th>CHECKER SLA</th>
          <th>LOCAL LATENCY</th>
        </tr>
      </thead>
      <tbody>
        {data.services.map((s: any) => {
          const metric = s.official || s.local,
            state = metric?.state || "UNKNOWN";
          return (
            <tr key={s.id}>
              <td>
                <div className="service-name">
                  <span className="service-symbol">{s.name[0]}</span>
                  <span>
                    {s.name}
                    <small>{s.body.owner || "Unassigned"}</small>
                  </span>
                </div>
              </td>
              <td>
                <Badge
                  tone={
                    state === "UP"
                      ? "green"
                      : state === "DOWN"
                        ? "red"
                        : "amber"
                  }
                >
                  <i />
                  {state}
                </Badge>
              </td>
              <td className="mono">
                {s.official?.sla != null
                  ? s.official.sla.toFixed(1) + "%"
                  : "—"}
                <div className="tiny-track">
                  <i style={{ width: (s.official?.sla || 0) + "%" }} />
                </div>
              </td>
              <td className="mono dim">
                {s.local?.latency != null ? s.local.latency + " ms" : "—"}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  ) : (
    <Empty>
      No services configured. Add your own service in Defense Center.
    </Empty>
  );
}
function EventList({ events }: any) {
  return events.length ? (
    <div className="event-list">
      {events.map((e: any) => (
        <div key={e.id}>
          <span className="mono dim">{stamp(e.created)}</span>
          <i
            className={e.level === "error" ? "event-dot error" : "event-dot"}
          />
          <div>
            <strong>{e.action}</strong>
            <p>{e.message}</p>
          </div>
        </div>
      ))}
    </div>
  ) : (
    <Empty>No events yet. Activity appears here as your team works.</Empty>
  );
}
function SLAChart() {
  const { data: metrics = [] } = useQuery<any[]>({
    queryKey: ["metrics"],
    queryFn: () => api("/metrics"),
    refetchInterval: 5000,
  });
  const { data: services = [] } = useDocs("services");
  const rows = new Map<number, any>();
  const ids = new Set<number>();
  for (const m of metrics.filter((m) => m.sla != null)) {
    ids.add(m.service_id);
    const time = Math.floor(m.created / 5) * 5;
    rows.set(time, {
      ...(rows.get(time) || { time }),
      ["service" + m.service_id]: m.sla,
    });
  }
  const values = [...rows.values()].sort((a, b) => a.time - b.time);
  const colors = ["#e86169", "#d6dce6", "#92b5a4", "#bda887", "#8fa6c4"];
  return values.length ? (
    <div className="chart">
      <div className="chart-legend">
        {[...ids].map((id, i) => (
          <span key={id} style={{ color: colors[i % colors.length] }}>
            {services.find((s) => s.id === id)?.name || "Service " + id}
          </span>
        ))}
      </div>
      <ResponsiveContainer width="100%" height={230}>
        <LineChart data={values}>
          <CartesianGrid
            stroke="#242529"
            strokeDasharray="3 5"
            vertical={false}
          />
          <XAxis
            dataKey="time"
            tickFormatter={stamp}
            stroke="#666970"
            fontSize={9}
            tickLine={false}
            axisLine={false}
          />
          <YAxis
            domain={[0, 100]}
            stroke="#666970"
            fontSize={10}
            tickLine={false}
            axisLine={false}
            width={32}
          />
          <Tooltip
            labelFormatter={(v) => stamp(Number(v))}
            contentStyle={{
              background: "#17181b",
              border: "1px solid #333",
              color: "#fff",
            }}
          />
          {[...ids].map((id, i) => (
            <Line
              key={id}
              name={services.find((s) => s.id === id)?.name || "Service " + id}
              type="stepAfter"
              dataKey={"service" + id}
              stroke={colors[i % colors.length]}
              strokeWidth={2}
              dot={false}
              connectNulls
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  ) : (
    <Empty>
      No checker SLA received. Local health checks never populate official SLA.
    </Empty>
  );
}

function ImportButton({ kind }: any) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <>
      <input
        type="file"
        ref={input}
        accept="application/json,.json"
        hidden
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f)
            action(async () => {
              if (f.size > 1048576) throw new Error("Project exceeds 1 MiB");
              return api("/import/" + kind, "POST", JSON.parse(await f.text()));
            }, "Project imported");
        }}
      />
      <Button onClick={() => input.current?.click()}>
        <Upload size={14} />
        Import
      </Button>
    </>
  );
}

function Flags({ data }: any) {
  const { data: flags = [] } = useQuery<any[]>({
    queryKey: ["flags"],
    queryFn: () => api("/flags"),
    refetchInterval: 2000,
  });
  const [text, setText] = useState(""),
    [source, setSource] = useState("manual"),
    [filter, setFilter] = useState("All");
  const file = useRef<HTMLInputElement>(null);
  return (
    <>
      <div className="stat-grid three">
        <Stat
          label="ACCEPTED"
          value={data.flags.Accepted || 0}
          detail="Confirmed by submission response"
          icon={Check}
        />
        <Stat
          label="INBOX"
          value={data.flags.New || 0}
          detail="Validated and deduplicated"
          icon={Flag}
        />
        <Stat
          label="REJECTED / ERRORS"
          value={(data.flags.Rejected || 0) + (data.flags.Error || 0)}
          detail="Uncertain requests never auto-retried"
          icon={TriangleAlert}
        />
      </div>
      <Section
        label="FLAG INBOX"
        aside={<Badge>FORMAT CONFIGURED IN SETTINGS</Badge>}
      >
        <div className="flag-input">
          <textarea
            aria-label="Flags"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Paste flags, one per line. Values are encrypted at rest."
          />
          <div>
            <label>
              Source
              <input
                value={source}
                onChange={(e) => setSource(e.target.value)}
              />
            </label>
            <Button
              kind="primary"
              disabled={!text.trim()}
              onClick={() =>
                action(async () => {
                  const r = await api("/flags", "POST", {
                    values: text.split(/\s+/).filter(Boolean),
                    source,
                  });
                  setText("");
                  toastGlobal(
                    `${r.new} new · ${r.duplicate} duplicate · ${r.invalid} invalid`,
                  );
                })
              }
            >
              <Plus size={14} />
              Add to inbox
            </Button>
          </div>
        </div>
        <div className="toolbar inside">
          <Button
            kind="primary"
            onClick={() =>
              action(
                () => api("/flags/submit", "POST"),
                "Queue processed; inspect statuses",
              )
            }
            disabled={!data.flags.New || data.emergency}
          >
            <ArrowUpRight size={14} />
            Submit queue (max 20)
          </Button>
          <Button onClick={() => file.current?.click()}>
            <Upload size={14} />
            Import text
          </Button>
          <input
            ref={file}
            hidden
            type="file"
            accept=".txt,.log"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f)
                action(async () => {
                  if (f.size > 1048576) throw new Error("File exceeds 1 MiB");
                  setText(await f.text());
                });
            }}
          />
          <div className="spacer" />
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            {[
              "All",
              "New",
              "Pending",
              "Submitted",
              "Accepted",
              "Rejected",
              "Expired",
              "Error",
            ].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </div>
        <table>
          <thead>
            <tr>
              <th>FINGERPRINT</th>
              <th>ROUND</th>
              <th>SOURCE</th>
              <th>RECEIVED</th>
              <th>STATUS</th>
              <th>ATTEMPTS / RESULT</th>
            </tr>
          </thead>
          <tbody>
            {flags
              .filter((f) => filter === "All" || f.status === filter)
              .map((f) => (
                <tr key={f.id}>
                  <td className="mono">{f.digest.slice(0, 14)}…</td>
                  <td className="mono">{f.round}</td>
                  <td>{f.source}</td>
                  <td className="mono dim">{stamp(f.received)}</td>
                  <td>
                    <Badge
                      tone={
                        f.status === "Accepted"
                          ? "green"
                          : ["Error", "Rejected"].includes(f.status)
                            ? "red"
                            : "amber"
                      }
                    >
                      {f.status}
                    </Badge>
                  </td>
                  <td className="dim">
                    {f.attempts} · {f.response || "Not dispatched"}
                  </td>
                </tr>
              ))}
          </tbody>
        </table>
        {!flags.length && (
          <Empty>
            The inbox is empty. Add flags manually, import a file or run a
            prepared collector.
          </Empty>
        )}
      </Section>
    </>
  );
}

function SLA({ data }: any) {
  return (
    <>
      <Section
        label="CHECKER SLA HISTORY"
        aside={<Badge>OFFICIAL CHECKER ONLY</Badge>}
      >
        <SLAChart />
      </Section>
      <Section label="SERVICE AVAILABILITY">
        <ServicesTable data={data} />
      </Section>
      <div className="operations-note">
        <TriangleAlert size={17} />
        <div>
          <strong>Unknown is not zero.</strong>
          <span>
            No official data is displayed as “—”. Local health checks remain
            separate from competition SLA.
          </span>
        </div>
      </div>
    </>
  );
}

const nodeKinds = [
  "manual",
  "webhook",
  "round",
  "timer",
  "script",
  "json",
  "regex",
  "filter",
  "condition",
  "transform",
  "deduplicate",
  "database",
  "api",
  "health",
  "notification",
  "log",
  "backup",
  "approval",
  "flags",
];
function FlowNode({ data }: any) {
  return (
    <div
      className={
        "flow-node " +
        (["manual", "round", "timer"].includes(data.kind) ? "trigger" : "")
      }
    >
      <Handle type="target" position={Position.Left} />
      <small>{data.kind.toUpperCase()}</small>
      <strong>{data.label || data.kind}</strong>
      <Handle
        type="source"
        position={Position.Right}
        id="true"
        style={{ top: "35%" }}
      />
      <Handle
        type="source"
        position={Position.Right}
        id="false"
        style={{ top: "75%", background: "#e44" }}
      />
    </div>
  );
}
const nodeTypes = { operator: FlowNode };
function WorkflowStudio() {
  const { data: docs = [] } = useDocs("workflows");
  const [id, setId] = useState<number | null>(null),
    [name, setName] = useState("Round health monitor"),
    [rev, setRev] = useState(1),
    [nodes, setNodes] = useState<Node[]>([
      {
        id: "n1",
        type: "operator",
        position: { x: 40, y: 130 },
        data: { kind: "manual", label: "Manual trigger" },
      },
    ]),
    [edges, setEdges] = useState<Edge[]>([]),
    [selected, setSelected] = useState<string | null>(null),
    [config, setConfig] = useState("");
  const { data: execs = [] } = useQuery<Doc[]>({
    queryKey: ["executions"],
    queryFn: () => api("/executions"),
    refetchInterval: 2000,
  });
  const save = async () => {
    const d = await api(
      "/documents/workflows" + (id ? "/" + id : ""),
      id ? "PUT" : "POST",
      { name, body: { nodes, edges }, revision: rev },
    );
    setId(d.id);
    setRev(d.revision);
    qc.invalidateQueries();
    return d;
  };
  return (
    <>
      <div className="toolbar">
        <select
          value={id || ""}
          onChange={(e) => {
            const d = docs.find((d) => d.id === +e.target.value);
            if (d) {
              setId(d.id);
              setName(d.name);
              setRev(d.revision);
              setNodes(d.body.nodes);
              setEdges(d.body.edges);
            }
          }}
        >
          <option value="">Unsaved workflow</option>
          {docs.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>
        <input
          aria-label="Workflow name"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button onClick={() => action(save, "Workflow saved")}>
          <Save size={14} />
          Save
        </Button>
        <Button
          kind="primary"
          onClick={() =>
            action(async () => {
              const d = await save();
              return api("/workflows/" + d.id + "/run", "POST");
            }, "Workflow started")
          }
        >
          <Play size={13} />
          Run
        </Button>
        <div className="spacer" />
        <ImportButton kind="workflows" />
        <Button
          onClick={() =>
            action(async () =>
              download("workflows.adcc.json", await api("/export/workflows")),
            )
          }
        >
          <Download size={14} />
          Export
        </Button>
      </div>
      <div className="workflow-layout">
        <aside className="node-library">
          <h3>NODE LIBRARY</h3>
          {nodeKinds.map((k) => (
            <button
              key={k}
              onClick={() => {
                const n = "n" + Date.now();
                setNodes((ns) => [
                  ...ns,
                  {
                    id: n,
                    type: "operator",
                    position: {
                      x: 230 + (ns.length % 3) * 180,
                      y: 80 + Math.floor(ns.length / 3) * 120,
                    },
                    data: { kind: k, label: k },
                  },
                ]);
              }}
            >
              <Plus size={12} />
              {k.replace("_", " ")}
            </button>
          ))}
        </aside>
        <div className="flow-canvas">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={(changes) =>
              setNodes((ns) => applyNodeChanges(changes, ns))
            }
            onEdgesChange={(changes) =>
              setEdges((es) => applyEdgeChanges(changes, es))
            }
            onConnect={(connection) =>
              setEdges((es) => addEdge(connection, es))
            }
            onNodeClick={(_, node) => {
              setSelected(node.id);
              setConfig(JSON.stringify(node.data, null, 2));
            }}
            nodeTypes={nodeTypes}
            colorMode="dark"
            fitView
          >
            <Background gap={20} color="#292b30" />
            <Controls />
          </ReactFlow>
        </div>
        <aside className="node-config">
          <h3>NODE CONFIGURATION</h3>
          {selected ? (
            <>
              <p className="mono dim">{selected}</p>
              <textarea
                aria-label="Node configuration"
                rows={14}
                value={config}
                onChange={(e) => setConfig(e.target.value)}
              />
              <Button
                onClick={() =>
                  action(async () => {
                    const d = JSON.parse(config);
                    setNodes((ns) =>
                      ns.map((n) =>
                        n.id === selected ? { ...n, data: d } : n,
                      ),
                    );
                  }, "Node updated")
                }
              >
                <Check size={14} />
                Apply configuration
              </Button>
              <p>
                Script: script_id
                <br />
                Health: service_id
                <br />
                Regex: pattern
                <br />
                API: endpoint
                <br />
                Condition: field, equals
                <br />
                Transform: mapping
                <br />
                Notification: message
              </p>
              <Button
                kind="danger-outline"
                onClick={() => {
                  setNodes((ns) => ns.filter((n) => n.id !== selected));
                  setEdges((es) =>
                    es.filter(
                      (e) => e.source !== selected && e.target !== selected,
                    ),
                  );
                  setSelected(null);
                }}
              >
                Remove node
              </Button>
            </>
          ) : (
            <p>
              Select a node to edit. Drag between handles to connect. For
              conditions: top output = true; bottom = false. Add a schedule for
              round/timer dispatch.
            </p>
          )}
        </aside>
      </div>
      <Section label="WORKFLOW EXECUTIONS">
        {execs.map((e) => (
          <div className="execution" key={e.id}>
            <div>
              <strong>
                #{e.id} {e.name}
              </strong>
              <Badge tone={e.body.status === "Succeeded" ? "green" : "amber"}>
                {e.body.status}
              </Badge>
              {["Running", "WaitingApproval"].includes(e.body.status) && (
                <Button
                  onClick={() =>
                    action(() =>
                      api("/executions/" + e.id + "/decision", "POST", {
                        decision: "cancel",
                      }),
                    )
                  }
                >
                  <Square size={12} />
                  Cancel
                </Button>
              )}
              {e.body.status === "WaitingApproval" &&
                ["approve", "reject"].map((decision) => (
                  <Button
                    key={decision}
                    onClick={() =>
                      action(() =>
                        api("/executions/" + e.id + "/decision", "POST", {
                          decision,
                        }),
                      )
                    }
                  >
                    {decision}
                  </Button>
                ))}
            </div>
            <code>
              {e.body.steps
                .map((s: any) => `${s.node}: ${s.status}`)
                .join(" → ")}
              {e.body.error && " / " + e.body.error}
            </code>
          </div>
        ))}
        {!execs.length && <Empty>No workflow runs yet.</Empty>}
      </Section>
    </>
  );
}

function Scheduler() {
  const { data: schedules = [] } = useDocs("schedules");
  const { data: scripts = [] } = useDocs("scripts");
  const { data: flows = [] } = useDocs("workflows");
  const [name, setName] = useState(""),
    [target, setTarget] = useState(""),
    [trigger, setTrigger] = useState("interval"),
    [interval, setIntervalValue] = useState(60);
  return (
    <>
      <AutomationFleet />
      <Section label="NEW SCHEDULE">
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            action(
              () =>
                api("/documents/schedules", "POST", {
                  name,
                  body: {
                    target_id: +target,
                    trigger,
                    interval,
                    enabled: true,
                  },
                }),
              "Schedule created",
            );
          }}
        >
          <label>
            Name
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label>
            Target
            <select
              required
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            >
              <option value="">Choose a target</option>
              {[...scripts, ...flows].map((d) => (
                <option key={d.id} value={d.id}>
                  {d.kind}/{d.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Trigger
            <select
              value={trigger}
              onChange={(e) => setTrigger(e.target.value)}
            >
              <option value="interval">Interval</option>
              <option value="round">Round start</option>
              <option value="round_end">Round end (last 3s)</option>
              {[
                "manual",
                "sla_change",
                "service_down",
                "patch_applied",
                "task_complete",
              ].map((t) => (
                <option key={t} value={t}>
                  {t.replaceAll("_", " ")}
                </option>
              ))}
            </select>
          </label>
          <label>
            Interval, seconds
            <input
              type="number"
              min={10}
              max={86400}
              value={interval}
              onChange={(e) => setIntervalValue(+e.target.value)}
            />
          </label>
          <Button type="submit" kind="primary">
            <Plus size={14} />
            Schedule
          </Button>
        </form>
      </Section>
      <Section label="SCHEDULED AUTOMATIONS">
        <table>
          <thead>
            <tr>
              <th>NAME</th>
              <th>TRIGGER</th>
              <th>LAST DISPATCH</th>
              <th>CONTROL</th>
            </tr>
          </thead>
          <tbody>
            {schedules.map((s) => (
              <tr key={s.id}>
                <td>{s.name}</td>
                <td>
                  {s.body.trigger} / {s.body.interval}s
                </td>
                <td className="mono">
                  {s.body.last_run ? stamp(s.body.last_run) : "Never"}
                </td>
                <td>
                  <Button
                    onClick={() =>
                      action(() =>
                        api("/documents/schedules/" + s.id, "PUT", {
                          ...s,
                          body: { ...s.body, enabled: !s.body.enabled },
                        }),
                      )
                    }
                  >
                    {s.body.enabled ? "Pause" : "Enable"}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!schedules.length && (
          <Empty>
            No schedules configured. Tasks only run after you create an enabled
            schedule.
          </Empty>
        )}
      </Section>
    </>
  );
}
function Team() {
  const { data: customRoles = [] } = useDocs("roles");
  const [discussion, setDiscussion] = useState<number | null>(null);
  const { data: users = [] } = useQuery<any[]>({
    queryKey: ["users"],
    queryFn: () => api("/users"),
  });
  const { data: tasks = [] } = useDocs("tasks");
  const [name, setName] = useState(""),
    [password, setPassword] = useState(""),
    [role, setRole] = useState("Observer"),
    [task, setTask] = useState("");
  return (
    <>
      <div className="two-col">
        <Section label="TEAM ROSTER">
          <div className="members">
            {users.map((u) => (
              <div key={u.id}>
                <div className="avatar">{u.name.slice(0, 2).toUpperCase()}</div>
                <strong>{u.name}</strong>
                <Badge>{u.role}</Badge>
              </div>
            ))}
          </div>
        </Section>
        <Section label="ADD TEAM ACCOUNT">
          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              action(async () => {
                await api("/users", "POST", { name, password, role });
                setPassword("");
              }, "Account created");
            }}
          >
            <label>
              Username
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <label>
              Password (12+ characters)
              <input
                required
                minLength={12}
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            <label>
              Role
              <select value={role} onChange={(e) => setRole(e.target.value)}>
                {[
                  "Captain",
                  "Developer",
                  "Defense",
                  "Analyst",
                  "Observer",
                  ...customRoles.map((r) => r.name),
                ].map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </label>
            <Button kind="primary" type="submit">
              <Plus size={14} />
              Create account
            </Button>
          </form>
        </Section>
      </div>
      <Section
        label="TASK BOARD"
        aside={
          <form
            className="inline"
            onSubmit={(e) => {
              e.preventDefault();
              action(async () => {
                await api("/documents/tasks", "POST", {
                  name: task,
                  body: { status: "Todo", comments: [] },
                });
                setTask("");
              });
            }}
          >
            <input
              required
              aria-label="Task title"
              placeholder="New team task"
              value={task}
              onChange={(e) => setTask(e.target.value)}
            />
            <Button type="submit">
              <Plus size={14} />
            </Button>
          </form>
        }
      >
        <div className="task-board">
          {["Todo", "In progress", "Done"].map((status) => (
            <div key={status}>
              <h3>
                {status.toUpperCase()}{" "}
                <span>
                  {tasks.filter((t) => t.body.status === status).length}
                </span>
              </h3>
              {tasks
                .filter((t) => t.body.status === status)
                .map((t) => (
                  <div className="task" key={t.id}>
                    <strong>{t.name}</strong>
                    <button
                      className="text-btn"
                      onClick={() => setDiscussion(t.id)}
                    >
                      Discuss / comments
                    </button>
                    <select
                      aria-label="Task status"
                      value={t.body.status}
                      onChange={(e) =>
                        action(() =>
                          api("/documents/tasks/" + t.id, "PUT", {
                            ...t,
                            body: { ...t.body, status: e.target.value },
                          }),
                        )
                      }
                    >
                      {["Todo", "In progress", "Done"].map((s) => (
                        <option key={s}>{s}</option>
                      ))}
                    </select>
                  </div>
                ))}
            </div>
          ))}
        </div>
      </Section>
      {discussion && (
        <Section label="TASK DISCUSSION">
          <Comments kind="tasks" id={discussion} />
        </Section>
      )}
      <RoleManager />
    </>
  );
}
function Knowledge() {
  const { data: docs = [] } = useDocs("notes");
  const [selected, setSelected] = useState<Doc | null>(null),
    [name, setName] = useState(""),
    [content, setContent] = useState(""),
    [tags, setTags] = useState(""),
    [search, setSearch] = useState("");
  return (
    <div className="knowledge">
      <aside>
        <div className="panel-head">
          <h3>TEAM KNOWLEDGE</h3>
          <button
            title="New note"
            onClick={() => {
              setSelected(null);
              setName("");
              setContent("# New note\n");
              setTags("");
            }}
          >
            <Plus size={16} />
          </button>
        </div>
        <input
          aria-label="Search notes"
          placeholder="Search notes and tags"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        {docs
          .filter((d) =>
            (d.name + JSON.stringify(d.body))
              .toLowerCase()
              .includes(search.toLowerCase()),
          )
          .map((d) => (
            <button
              key={d.id}
              className={selected?.id === d.id ? "active" : ""}
              onClick={() => {
                setSelected(d);
                setName(d.name);
                setContent(d.body.content || "");
                setTags((d.body.tags || []).join(", "));
              }}
            >
              <BookOpen size={14} />
              <span>
                {d.name}
                <small>{(d.body.tags || []).join(" / ")}</small>
              </span>
            </button>
          ))}
      </aside>
      <Section
        label={
          selected
            ? "EDIT NOTE / REV " + selected.revision
            : "NEW MARKDOWN NOTE"
        }
      >
        <div className="form">
          <label>
            Title
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label>
            Tags
            <input
              value={tags}
              onChange={(e) => setTags(e.target.value)}
              placeholder="service, checklist, api"
            />
          </label>
          <Editor
            height="420px"
            theme="vs-dark"
            language="markdown"
            value={content}
            onChange={(v) => setContent(v || "")}
            options={{
              minimap: { enabled: false },
              wordWrap: "on",
              fontSize: 13,
            }}
          />
          <Button
            kind="primary"
            disabled={!name}
            onClick={() =>
              action(async () => {
                const d = await api(
                  "/documents/notes" + (selected ? "/" + selected.id : ""),
                  selected ? "PUT" : "POST",
                  {
                    name,
                    body: {
                      content,
                      tags: tags
                        .split(",")
                        .map((t) => t.trim())
                        .filter(Boolean),
                    },
                    revision: selected?.revision || 1,
                  },
                );
                setSelected(d);
              }, "Note version saved")
            }
          >
            <Save size={14} />
            Save note
          </Button>
          {selected && (
            <NoteExtras
              id={selected.id}
              loadVersion={(body) => {
                setContent(body.content || "");
                setTags((body.tags || []).join(", "));
              }}
            />
          )}
        </div>
      </Section>
    </div>
  );
}
function Traffic() {
  const { data: captures = [] } = useQuery<Doc[]>({
    queryKey: ["traffic"],
    queryFn: () => api("/traffic"),
  });
  const [search, setSearch] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const records = captures
    .flatMap((c) => c.body.records.map((r: any) => ({ ...r, capture: c.name })))
    .filter((r) =>
      JSON.stringify(r).toLowerCase().includes(search.toLowerCase()),
    );
  return (
    <>
      <div className="toolbar">
        <Button kind="primary" onClick={() => input.current?.click()}>
          <Upload size={14} />
          Import PCAP / PCAPNG
        </Button>
        <input
          ref={input}
          type="file"
          accept=".pcap,.pcapng"
          hidden
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file)
              action(async () => {
                if (file.size > 10485760)
                  throw new Error("Capture exceeds 10 MiB");
                const body = new FormData();
                body.append("file", file);
                const r = await fetch("/api/traffic/import", {
                  method: "POST",
                  headers: { "X-Center-Request": "1" },
                  body,
                });
                const data = await r.json();
                if (!r.ok) throw new Error(data.detail);
              }, "Capture analyzed locally");
          }}
        />
        <input
          aria-label="Filter traffic"
          placeholder="Filter protocol, URI, address, status…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="spacer" />
        <Button onClick={() => download("traffic-records.json", records)}>
          <Download size={14} />
          Export filtered records
        </Button>
      </div>
      <Section
        label="OFFLINE TRAFFIC RECORDS"
        aside={<Badge>PASSIVE · MAX 500 PACKETS / CAPTURE</Badge>}
      >
        <table>
          <thead>
            <tr>
              {[
                "TIME",
                "SOURCE",
                "DESTINATION",
                "PROTOCOL",
                "METHOD / URI",
                "STATUS",
              ].map((v) => (
                <th key={v}>{v}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {records.map((r: any, i: number) => (
              <tr key={i}>
                <td className="mono">{stamp(+r.time)}</td>
                <td className="mono">{r.source}</td>
                <td className="mono">{r.destination}</td>
                <td>
                  <Badge>{r.protocol}</Badge>
                </td>
                <td className="mono">
                  {r.method} {r.uri}
                </td>
                <td className="mono">{r.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!records.length && (
          <Empty>
            Import a capture from your own services. This module never starts a
            network capture or blocks an address.
          </Empty>
        )}
      </Section>
    </>
  );
}
function SettingsPage({ data }: any) {
  const { data: cfg } = useQuery({
    queryKey: ["settings"],
    queryFn: () => api("/settings"),
  });
  const [text, setText] = useState(""),
    [secretName, setSecretName] = useState(""),
    [secretValue, setSecretValue] = useState("");
  const { data: secrets = [] } = useQuery<any[]>({
    queryKey: ["secrets"],
    queryFn: () => api("/secrets"),
  });
  useEffect(() => {
    if (cfg) setText(JSON.stringify(cfg, null, 2));
  }, [cfg]);
  return (
    <>
      <GameDaySetup />
      <div className="two-col">
        <Section label="SECRET VAULT">
          <form
            className="form"
            onSubmit={(e) => {
              e.preventDefault();
              action(async () => {
                await api("/secrets", "POST", {
                  name: secretName,
                  value: secretValue,
                });
                setSecretValue("");
              }, "Secret encrypted and saved");
            }}
          >
            <label>
              Name
              <input
                required
                pattern="[a-zA-Z0-9_-]{1,80}"
                value={secretName}
                onChange={(e) => setSecretName(e.target.value)}
              />
            </label>
            <label>
              Value (never readable through API)
              <input
                type="password"
                required
                value={secretValue}
                onChange={(e) => setSecretValue(e.target.value)}
                autoComplete="off"
              />
            </label>
            <Button type="submit">
              <Save size={14} />
              Store secret
            </Button>
            <div className="inline">
              {secrets.map((s) => (
                <Badge key={s.name}>{s.name}</Badge>
              ))}
            </div>
            <p className="muted">
              Fernet encryption. Keep data/vault.key with your offline backup.
              Private SSH keys are rejected.
            </p>
          </form>
        </Section>
      </div>
      <Section
        label="CENTRAL CONFIGURATION / SCOPE / API"
        aside={<Badge tone="red">OUTBOUND DENIED BY DEFAULT</Badge>}
      >
        <div className="config-help">
          <p>
            Game requests require literal IPs, allowed CIDRs and declared
            service ports. The official API supports explicitly pinned DNS
            addresses. Redirects and environment proxies are disabled.
          </p>
          <p>
            Official API requires a documentation URL, verified authentication,
            explicit endpoint paths and response mapping. No organizer endpoints
            are prefilled. Use the game-day form above to configure issued scope
            and URLs.
          </p>
        </div>
        <Editor
          height="440px"
          theme="vs-dark"
          language="json"
          value={text}
          onChange={(v) => setText(v || "")}
          options={{ minimap: { enabled: false }, fontSize: 13 }}
        />
        <div className="toolbar inside">
          <Button
            kind="primary"
            onClick={() =>
              action(
                () => api("/settings", "PUT", JSON.parse(text)),
                "Configuration validated and saved",
              )
            }
          >
            <Save size={14} />
            Validate & save
          </Button>
          <Button
            onClick={() =>
              action(
                () => api("/api/test", "POST"),
                "Official API connection verified",
              )
            }
          >
            <Network size={14} />
            Test connection
          </Button>
          <Button
            onClick={() =>
              action(
                () => api("/api/sync", "POST"),
                "Official metrics synchronized",
              )
            }
          >
            <RotateCcw size={14} />
            Sync official metrics
          </Button>
          <div className="spacer" />
          <Button
            onClick={() =>
              action(async () => {
                const r = await api("/backup", "POST");
                location.assign("/api/backup/" + r.filename);
              }, "SQLite backup created")
            }
          >
            <Download size={14} />
            Backup database
          </Button>
        </div>
      </Section>
      <SSHKeyVault />
      <Section label="AUDIT LOG">
        <Audit />
      </Section>
    </>
  );
}
function Audit() {
  const { data: events = [] } = useQuery<any[]>({
    queryKey: ["events"],
    queryFn: () => api("/events"),
    refetchInterval: 5000,
  });
  return <EventList events={events.slice(0, 30)} />;
}

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <QueryClientProvider client={qc}>
      <App />
    </QueryClientProvider>
  </React.StrictMode>,
);
