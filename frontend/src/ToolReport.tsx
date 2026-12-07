import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileText,
  KeyRound,
  LoaderCircle,
  ShieldAlert,
} from "lucide-react";
import { api } from "./api";
import { action, Button } from "./ui";
import { RunAnswer } from "./RunAnswer";

export type ScanJob = {
  engine: string;
  run_id: number;
  status: string;
  host?: string;
  port?: number;
  detail?: string;
  requests?: number;
};
export const statusLabels: Record<string, string> = {
  Queued: "У черзі",
  Running: "Працює",
  Succeeded: "Завершено",
  Failed: "Не завершено",
  Partial: "Частково",
  TimedOut: "Час вийшов",
  Cancelled: "Зупинено",
};
const severityLabels: Record<string, string> = {
  critical: "Критично",
  high: "Високий ризик",
  medium: "Середній ризик",
  low: "Низький ризик",
  info: "Інформація",
};
const escape = (value: unknown) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ]!,
  );
function saveFile(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function downloadReport(report: any) {
  const rows = report.findings
    .map(
      (f: any) =>
        `<article><h2>${escape(f.title)}</h2><p>${escape(f.url)}</p><dl>${[
          "parameter",
          "place",
          "type",
          "dbms",
          "template",
          "payload",
          "evidence",
        ]
          .filter((k) => f[k])
          .map(
            (k) => `<dt>${escape(k)}</dt><dd><pre>${escape(f[k])}</pre></dd>`,
          )
          .join("")}</dl></article>`,
    )
    .join("");
  saveFile(
    `REDLINE_${report.engine}_${report.run_id}.html`,
    `<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>REDLINE — ${escape(report.engine)}</title><style>body{font:16px/1.65 system-ui;max-width:1000px;margin:40px auto;padding:24px;color:#172033;background:#f4f6fa}main,article{background:white;padding:28px;border:1px solid #dbe0e8;border-radius:14px;margin:20px 0}h1{font-size:30px}h2{font-size:22px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f0f2f6;padding:16px}dt{font-weight:700}dd{margin:0}li{overflow-wrap:anywhere}.tag{color:#9d3030;font-weight:700}@media print{body{background:white;margin:0}}</style><main><p class="tag">REDLINE / ЗВІТ ПЕРЕВІРКИ</p><h1>${escape(report.engine)} · ${escape(report.host)}:${escape(report.port)}</h1><h2>${escape(report.title)}</h2><p>${escape(report.detail)}</p><p>Запуск №${escape(report.run_id)} · Запитів: ${escape(report.requests ?? "невідомо")} · Знахідок: ${report.finding_count}</p><p>Покриття: ${report.coverage_complete ? "інструмент завершив роботу" : "часткове або є пропущені перевірки"}. Відсутність знахідок не доводить безпечність сайту.</p></main>${rows}<article><h2>Адреси, передані інструменту</h2><ul>${(report.input_urls?.length ? report.input_urls : report.urls).map((u: string) => `<li>${escape(u)}</li>`).join("")}</ul>${report.blocked_urls.length ? `<h2>Адреси без доступу</h2><ul>${report.blocked_urls.map((u: string) => `<li>${escape(u)}</li>`).join("")}</ul>` : ""}<h2>Перевірки інструмента</h2><ul>${report.tests.map((t: string) => `<li>${escape(t)}</li>`).join("")}</ul></article></html>`,
    "text/html;charset=utf-8",
  );
}
function downloadCsv(report: any) {
  const cell = (v: unknown) => {
    let s = String(v ?? "");
    if (/^[=+@-]/.test(s)) s = "'" + s;
    return '"' + s.replaceAll('"', '""') + '"';
  };
  saveFile(
    `sqlmap_${report.run_id}.csv`,
    "\uFEFF" +
      [
        report.csv_columns,
        ...report.csv_rows.map((r: any) =>
          report.csv_columns.map((k: string) => r[k]),
        ),
      ]
        .map((row: any[]) => row.map(cell).join(","))
        .join("\r\n"),
    "text/csv;charset=utf-8",
  );
}
export function ToolReport({
  job,
  onSignIn,
}: {
  job: ScanJob;
  onSignIn: () => void;
}) {
  const running = ["Running", "Queued"].includes(job.status);
  const { data: report, isLoading } = useQuery<any>({
    queryKey: ["scanner-report", job.run_id, job.status],
    queryFn: () => api(`/scanners/jobs/${job.run_id}/report`),
    refetchInterval: running ? 2000 : false,
  });
  const verdict =
    report?.verdict ||
    (running ? "running" : job.status === "Partial" ? "partial" : "unknown");
  const Icon =
    verdict === "needs_login"
      ? KeyRound
      : verdict === "findings"
        ? ShieldAlert
        : verdict === "running"
          ? LoaderCircle
          : ["no_findings", "discovered"].includes(verdict)
            ? CheckCircle2
            : AlertTriangle;
  const title =
    report?.title ||
    (isLoading
      ? "Готую звіт…"
      : running
        ? "Перевірка триває"
        : "Відкрий журнал, щоб побачити відповідь");
  return (
    <section className="tool-report" aria-label={`Звіт ${job.engine}`}>
      <div className="report-title-row">
        <div>
          <span className="scan-eyebrow">РЕЗУЛЬТАТ ІНСТРУМЕНТА</span>
          <h3>Звіт {job.engine}</h3>
          <p>
            Запуск №{job.run_id}
            {report?.started
              ? ` · ${new Date(report.started * 1000).toLocaleString("uk-UA")}`
              : ""}
          </p>
        </div>
        <span className={`scan-status ${verdict}`}>
          {statusLabels[job.status] || job.status}
        </span>
      </div>
      <div className={`report-verdict ${verdict}`}>
        <Icon size={26} className={running ? "scan-spin" : ""} />
        <div>
          <h4>{title}</h4>
          <p>
            {verdict === "needs_login"
              ? "Сайт повернув 401/403 і не пустив sqlmap до частини адрес. Увійди на сайт, збережи кукі та повтори перевірку."
              : report?.detail ||
                job.detail ||
                "Деталі з’являться під час перевірки."}
          </p>
          {verdict === "needs_login" && (
            <Button kind="primary" onClick={onSignIn}>
              <KeyRound size={16} />
              Увійти на сайт
            </Button>
          )}
        </div>
      </div>
      <div className="report-stats">
        <div>
          <span>Знайдено проблем</span>
          <strong>{report ? report.finding_count : "—"}</strong>
        </div>
        <div>
          <span>Запитів до сайту</span>
          <strong>{report?.requests ?? job.requests ?? "—"}</strong>
        </div>
        <div>
          <span>Адрес у запуску</span>
          <strong>
            {report
              ? (report.input_url_count ??
                report.input_urls?.length ??
                report.urls.length)
              : "—"}
          </strong>
        </div>
        <div>
          <span>Покриття</span>
          <strong className="report-stat-word">
            {running
              ? "У роботі"
              : report?.coverage_complete
                ? "Завершено"
                : "Часткове"}
          </strong>
        </div>
      </div>
      {!!report?.findings?.length && (
        <div className="report-findings">
          <h4>Що знайшов інструмент</h4>
          {report.findings.map((finding: any, i: number) => (
            <article className="report-finding" key={i}>
              <div className="report-finding-heading">
                <span className="finding-severity">
                  {severityLabels[finding.severity] ||
                    finding.severity ||
                    "знахідка"}
                </span>
                <h4>{finding.title}</h4>
              </div>
              {finding.url && <p className="mono report-url">{finding.url}</p>}
              <dl>
                {[
                  ["parameter", "Параметр"],
                  ["place", "Де"],
                  ["type", "Спосіб перевірки"],
                  ["dbms", "База даних"],
                  ["template", "Перевірка Nuclei"],
                ].map(([k, label]) =>
                  finding[k] ? (
                    <div key={k}>
                      <dt>{label}</dt>
                      <dd>{finding[k]}</dd>
                    </div>
                  ) : null,
                )}
              </dl>
              {finding.payload && (
                <details>
                  <summary>Запит, який спрацював</summary>
                  <pre>{finding.payload}</pre>
                  <Button
                    onClick={() =>
                      action(() =>
                        navigator.clipboard.writeText(finding.payload),
                      )
                    }
                  >
                    Скопіювати запит
                  </Button>
                </details>
              )}
              {finding.evidence && <pre>{finding.evidence}</pre>}
            </article>
          ))}
        </div>
      )}
      {report && !report.finding_count && !running && (
        <p className="report-note">
          {verdict === "needs_login"
            ? "Знахідок немає, бо перевірки пропущено через відсутність входу."
            : verdict === "partial" || verdict === "error"
              ? "Знахідок у збереженому виводі немає. Перевірка неповна."
              : job.engine === "sqlmap" || job.engine === "nuclei"
                ? "Інструмент не підтвердив вразливостей у виконаних перевірках."
                : "Знайдені сторінки й технології передано наступним інструментам."}
        </p>
      )}
      {!!report?.blocked_urls?.length && (
        <details className="report-section">
          <summary>
            Куди не вдалося зайти · {report.blocked_urls.length}
          </summary>
          <ul className="report-url-list">
            {report.blocked_urls.map((url: string) => (
              <li key={url}>
                <span className="http-code denied">401 / 403</span>
                <code>{url}</code>
              </li>
            ))}
          </ul>
        </details>
      )}
      {!!report?.tests?.length && (
        <details className="report-section">
          <summary>
            Які перевірки виконав {job.engine} · {report.tests.length}
          </summary>
          <ul>
            {report.tests.map((t: string) => (
              <li key={t}>{t}</li>
            ))}
          </ul>
        </details>
      )}
      <div className="report-actions">
        <Button disabled={!report} onClick={() => downloadReport(report)}>
          <Download size={16} />
          Завантажити звіт
        </Button>
        {report?.csv_columns?.length > 0 && (
          <Button onClick={() => downloadCsv(report)}>CSV sqlmap</Button>
        )}
        <Button
          disabled={!report}
          onClick={() =>
            action(() =>
              navigator.clipboard.writeText(
                `${report.title}\n${report.detail}\n${JSON.stringify(report.findings, null, 2)}`,
              ),
            )
          }
        >
          <FileText size={16} />
          Скопіювати підсумок
        </Button>
      </div>
      <div className="report-raw">
        <RunAnswer runId={job.run_id} buttonLabel="Повний журнал" />
      </div>
    </section>
  );
}
