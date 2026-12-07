import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { action, Button, qc } from "./ui";
import { BrowserAuth } from "./BrowserAuth";
import { RunAnswer } from "./RunAnswer";

type Job = {
  engine: string;
  run_id: number;
  status: string;
  host?: string;
  port?: number;
  detail?: string;
  requests?: number;
};
const labels: Record<string, string> = {
  Queued: "Чекає",
  Running: "Працює…",
  Succeeded: "Завершено",
  Failed: "Не завершено — дивись відповідь",
  Partial: "Частково",
  TimedOut: "Час вийшов",
  Cancelled: "Зупинено",
};
export function NativeScanners({
  host,
  port,
  runs = [],
  urls = [],
}: {
  host: string;
  port: number;
  runs?: Job[];
  urls?: string[];
}) {
  const [starting, setStarting] = useState(false);
  const [browserActive, setBrowserActive] = useState(false);
  const { data: installed } = useQuery({
    queryKey: ["scanners-status"],
    queryFn: () => api("/scanners/status"),
    staleTime: 30000,
  });
  const { data: history = [] } = useQuery<Job[]>({
    queryKey: ["scanner-jobs"],
    queryFn: () => api("/scanners/jobs"),
    refetchInterval: 2000,
  });
  const found = history.filter((j) => j.host === host && j.port === port);
  const jobs = [
    ...found,
    ...runs.filter((r) => !found.some((j) => j.run_id === r.run_id)),
  ];
  const active =
    browserActive || jobs.some((j) => ["Queued", "Running"].includes(j.status));
  const start = (engine: string) =>
    action(async () => {
      setStarting(true);
      try {
        await api("/scanners/run", "POST", { engine, host, port });
        await qc.invalidateQueries({ queryKey: ["scanner-jobs"] });
      } finally {
        setStarting(false);
      }
    });
  return (
    <div className="native-scanners">
      <p>
        Автоматично: httpx → Katana → sqlmap → Nuclei. Знайдені сторінки й API
        передаються між інструментами.
      </p>
      {installed && !installed.ready && (
        <p>Інструменти ще не встановлено на сервері.</p>
      )}
      <BrowserAuth
        host={host}
        port={port}
        busy={active || starting}
        onBrowserActive={setBrowserActive}
      />
      {urls.length > 0 && (
        <details>
          <summary>Знайдені сторінки й API: {urls.length}</summary>
          <textarea
            aria-label={`Сторінки й API ${host}:${port}`}
            readOnly
            rows={6}
            value={urls.join("\n")}
            style={{ width: "100%" }}
          />
          <Button
            onClick={() =>
              action(() => navigator.clipboard.writeText(urls.join("\n")))
            }
          >
            Скопіювати адреси
          </Button>
        </details>
      )}
      <details>
        <summary>Запустити окремий інструмент</summary>
        <div className="toolbar">
          <Button
            disabled={starting || active || !installed?.ready}
            onClick={() => start("httpx")}
          >
            Запустити httpx
          </Button>
          <Button
            disabled={starting || active || !installed?.ready}
            onClick={() => start("katana")}
          >
            Запустити Katana
          </Button>
          <Button
            disabled={starting || active || !installed?.ready}
            onClick={() => start("nuclei")}
          >
            Запустити Nuclei
          </Button>
          <Button
            disabled={starting || active || !installed?.ready}
            onClick={() => start("sqlmap")}
          >
            Запустити sqlmap
          </Button>
        </div>
      </details>
      {jobs.slice(0, 12).map((j) => (
        <details key={j.run_id} open={["Queued", "Running"].includes(j.status)}>
          <summary>
            {j.engine} · {labels[j.status] || j.status} · №{j.run_id}
          </summary>
          {j.detail && <p>{j.detail}</p>}
          {["Queued", "Running"].includes(j.status) && (
            <Button
              onClick={() =>
                action(async () => {
                  await api(`/runs/${j.run_id}/stop`, "POST");
                  await qc.invalidateQueries({ queryKey: ["scanner-jobs"] });
                })
              }
            >
              Зупинити {j.engine}
            </Button>
          )}
          <RunAnswer runId={j.run_id} />
        </details>
      ))}
      <small>
        До 2 хвилин на інструмент. Якщо часу не вистачило, результат частковий.
        Burp Community працює вручну.
      </small>
    </div>
  );
}
