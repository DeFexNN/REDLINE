import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Globe2,
  Map,
  Database,
  ShieldCheck,
  Play,
  Square,
  History,
  ExternalLink,
  Copy,
} from "lucide-react";
import { api } from "./api";
import { action, Button, qc } from "./ui";
import { BrowserAuth } from "./BrowserAuth";
import { ToolReport, statusLabels, type ScanJob } from "./ToolReport";

const tools = [
  {
    id: "httpx",
    label: "Сайт",
    description: "Сервіс і технології",
    icon: Globe2,
  },
  { id: "katana", label: "Сторінки", description: "Шляхи та API", icon: Map },
  {
    id: "sqlmap",
    label: "sqlmap",
    description: "Перевірка бази даних",
    icon: Database,
  },
  {
    id: "nuclei",
    label: "Nuclei",
    description: "Відомі проблеми",
    icon: ShieldCheck,
  },
];
export function NativeScanners({
  host,
  port,
  runs = [],
  urls = [],
}: {
  host: string;
  port: number;
  runs?: ScanJob[];
  urls?: string[];
}) {
  const [starting, setStarting] = useState(false);
  const [browserActive, setBrowserActive] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [chosenRun, setChosenRun] = useState<number | null>(null);
  const [authSignal, setAuthSignal] = useState(0);
  const { data: installed } = useQuery({
    queryKey: ["scanners-status"],
    queryFn: () => api("/scanners/status"),
    staleTime: 30000,
  });
  const { data: history = [] } = useQuery<ScanJob[]>({
    queryKey: ["scanner-jobs"],
    queryFn: () => api("/scanners/jobs"),
    refetchInterval: 2000,
  });
  const found = history.filter((j) => j.host === host && j.port === port);
  const jobs = [
    ...found,
    ...runs.filter((r) => !found.some((j) => j.run_id === r.run_id)),
  ].sort((a, b) => b.run_id - a.run_id);
  const activeJob = jobs.find((j) => ["Queued", "Running"].includes(j.status));
  const active =
    browserActive || jobs.some((j) => ["Queued", "Running"].includes(j.status));
  const engine =
    selected ||
    (jobs.some((j) => j.engine === "sqlmap")
      ? "sqlmap"
      : jobs.find((j) => j.status === "Running")?.engine ||
        jobs[0]?.engine ||
        "sqlmap");
  const job =
    (chosenRun ? jobs.find((j) => j.run_id === chosenRun) : null) ||
    jobs.find((j) => j.engine === engine);
  const start = () =>
    action(async () => {
      setStarting(true);
      try {
        const result = await api("/scanners/run", "POST", {
          engine,
          host,
          port,
        });
        setSelected(engine);
        setChosenRun(result.run_id);
        await qc.invalidateQueries({ queryKey: ["scanner-jobs"] });
      } finally {
        setStarting(false);
      }
    });
  return (
    <div className="native-scanners">
      <div
        className="scanner-tool-tabs"
        role="tablist"
        aria-label="Інструменти сервісу"
      >
        {tools.map((tool) => {
          const current = jobs.find((j) => j.engine === tool.id);
          const Icon = tool.icon;
          return (
            <button
              key={tool.id}
              role="tab"
              aria-selected={engine === tool.id}
              onClick={() => {
                setSelected(tool.id);
                setChosenRun(null);
              }}
            >
              <Icon size={20} />
              <span>
                <strong>{tool.label}</strong>
                <small>{tool.description}</small>
              </span>
              <i className={`tool-dot ${current?.status || "idle"}`} />
            </button>
          );
        })}
      </div>
      <div className="scanner-tool-toolbar">
        <p>
          {tools.find((t) => t.id === engine)?.description}
          <span> / {engine}</span>
        </p>
        <div>
          <Button
            kind="primary"
            disabled={starting || active || !installed?.ready}
            onClick={start}
          >
            <Play size={15} />
            {starting
              ? "Запускаю…"
              : `Запустити ${engine === "nuclei" ? "Nuclei" : engine === "katana" ? "Katana" : engine}`}
          </Button>
          {activeJob && (
            <Button
              onClick={() =>
                action(async () => {
                  await api(`/runs/${activeJob.run_id}/stop`, "POST");
                  await qc.invalidateQueries({ queryKey: ["scanner-jobs"] });
                })
              }
            >
              <Square size={14} />
              Зупинити {activeJob.engine}
            </Button>
          )}
        </div>
      </div>
      {installed && !installed.ready && (
        <div className="scan-callout">
          Інструменти ще не встановлено на сервері.
        </div>
      )}
      {job ? (
        <ToolReport
          key={job.run_id}
          job={job}
          onSignIn={() =>
            action(async () => {
              if (activeJob) {
                await api(`/runs/${activeJob.run_id}/stop`, "POST");
                await qc.invalidateQueries({ queryKey: ["scanner-jobs"] });
              }
              setAuthSignal((n) => n + 1);
            })
          }
        />
      ) : (
        <div className="scan-empty">
          <Database size={28} />
          <h4>{engine} ще не запускався</h4>
          <p>
            Натисни «Запустити {engine}», щоб отримати звіт цього інструмента.
          </p>
        </div>
      )}
      <BrowserAuth
        host={host}
        port={port}
        busy={active || starting}
        onBrowserActive={setBrowserActive}
        openSignal={authSignal}
      />
      {urls.length > 0 && (
        <details className="report-section discovered-pages">
          <summary>
            <Map size={17} />
            Знайдені сторінки й API{" "}
            <span className="scan-count">{urls.length}</span>
          </summary>
          <div className="discovered-pages-head">
            <p>Адреси, які знайшли інструменти й передали далі.</p>
            <Button
              onClick={() =>
                action(() => navigator.clipboard.writeText(urls.join("\n")))
              }
            >
              <Copy size={15} />
              Скопіювати адреси
            </Button>
          </div>
          <ul className="report-url-list">
            {urls.map((url) => (
              <li key={url}>
                <span className="http-code">URL</span>
                <code>{url}</code>
                <a
                  href={url}
                  target="_blank"
                  rel="noreferrer"
                  aria-label={`Відкрити ${url}`}
                >
                  <ExternalLink size={15} />
                </a>
              </li>
            ))}
          </ul>
        </details>
      )}
      {jobs.length > 1 && (
        <details className="report-section">
          <summary>
            <History size={17} />
            Попередні запуски <span className="scan-count">{jobs.length}</span>
          </summary>
          <div className="scanner-history">
            {jobs.slice(0, 20).map((j) => (
              <button
                key={j.run_id}
                onClick={() => {
                  setSelected(j.engine);
                  setChosenRun(j.run_id);
                }}
              >
                <strong>{j.engine}</strong>
                <span>{statusLabels[j.status] || j.status}</span>
                <span>{j.requests != null ? `${j.requests} запитів` : ""}</span>
                <span>№{j.run_id}</span>
              </button>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}
