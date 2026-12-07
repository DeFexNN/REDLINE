import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Radar, Square } from "lucide-react";
import { api } from "./api";
import { action, Badge, Button, qc } from "./ui";
import { ServiceCard } from "./ServiceCard";
import { NativeScanners } from "./NativeScanners";
import { WebMap } from "./WebMap";
import { MethodResult } from "./MethodResult";
import { RunAnswer } from "./RunAnswer";
import { LibraryEntry } from "./ScriptLibrary";

export function NetworkDiscovery({
  simple = false,
  officialURLs = [],
  excludeCIDRs = [],
  onApplied,
}: {
  simple?: boolean;
  officialURLs?: string[];
  excludeCIDRs?: string[];
  onApplied?: (config: any) => void;
}) {
  const [scope, setScope] = useState("");
  const [ports, setPorts] = useState("");
  const [starting, setStarting] = useState(false);
  const [jobID, setJobID] = useState<number | null>(null);
  const delivered = useRef<number | null>(null);
  const { data: jobs = [] } = useQuery<any[]>({
    queryKey: ["network-discovery"],
    queryFn: () => api("/preparation/network/scans"),
    refetchInterval: 1000,
  });
  const job =
    jobID !== null ? jobs.find((entry) => entry.id === jobID) : jobs[0];
  const state = starting ? undefined : job?.body;
  const running =
    starting || jobs.some((entry) => entry.body.status === "Running");
  useEffect(() => {
    if (jobID === null && jobs[0]?.body.status === "Running")
      setJobID(jobs[0].id);
  }, [jobs, jobID]);
  useEffect(() => {
    if (
      !job ||
      !state ||
      job.id !== jobID ||
      !state.applied ||
      delivered.current === job.id
    )
      return;
    delivered.current = job.id;
    onApplied?.(state.applied);
    qc.invalidateQueries({ queryKey: ["settings"] });
    qc.invalidateQueries({ queryKey: ["targets"] });
    qc.invalidateQueries({ queryKey: ["competition-readiness"] });
  }, [job, jobID, state, onApplied]);
  const phases: Record<string, string> = {
    quick: "Шукаю хости й основні порти",
    ports: "Перевіряю вибрані TCP-порти",
    identify: "Визначаю протоколи сервісів",
    checks: "Перевіряю сервіси й шукаю флаги",
  };
  const checkLabels: Record<string, string> = {
    Confirmed: "Спрацювало",
    Matched: "Знайдено ознаку",
    NotConfirmed: "Ознаку не знайдено",
    Inconclusive: "Результат неясний",
    Unsupported: "Готового способу немає",
    Skipped: "Пропущено",
    Available: "Перевірено",
    Running: "Перевіряю…",
    Cancelled: "Зупинено",
  };
  const start = (checkServices: boolean, inputScope = scope) =>
    action(async () => {
      setStarting(true);
      try {
        const result = await api("/preparation/network/scan", "POST", {
          scope: inputScope,
          ports,
          check_services: checkServices,
          native_tools: checkServices,
          official_urls: officialURLs.filter(Boolean),
          exclude_cidrs: excludeCIDRs,
        });
        setJobID(result.job_id);
      } finally {
        setStarting(false);
      }
    });
  const labels: Record<string, string> = {
    Succeeded: "Перевірку завершено",
    Partial: "Знайдене збережено; сканування часткове",
    Cancelled: "Сканування зупинено",
    Failed: "Сканування не завершилося",
    Interrupted: "Сканування перерване перезапуском",
  };
  const nativeView =
    state?.native_tools ||
    state?.results?.some((r: any) => r.assessment?.native_runs);
  return (
    <div className="network-discovery">
      <strong>Введи IP суперника</strong>
      <p className="setup-help">
        Введи IP. Програма знайде сервіси й підготує звіт для кожного
        інструмента.
      </p>
      <div className="toolbar network-scope-input">
        <input
          aria-label="IP або підмережа"
          placeholder="10.10.10.5 або 10.10.10.0/24"
          value={scope}
          onChange={(event) => setScope(event.target.value)}
          disabled={running}
        />
        <Button
          kind="primary"
          disabled={!scope.trim() || running}
          onClick={() => start(true)}
        >
          <Radar size={15} /> {running ? "Перевіряю…" : "Перевірити IP"}
        </Button>
        {state?.status === "Running" && job && (
          <Button
            onClick={() =>
              action(() =>
                api(`/preparation/network/scans/${job.id}/cancel`, "POST"),
              )
            }
          >
            <Square size={14} /> Зупинити
          </Button>
        )}
      </div>
      <details open={!simple}>
        <summary>Інші порти та лише пошук сервісів</summary>
        <Button
          disabled={!scope.trim() || running}
          onClick={() => start(false)}
        >
          Сканувати й заповнити
        </Button>
        <label className="network-port-input">
          Порти (необов’язково)
          <input
            aria-label="Порти для сканування"
            placeholder="Топ-1000 за замовчуванням; або 22,80,443,8000-9000"
            value={ports}
            onChange={(event) => setPorts(event.target.value)}
            disabled={running}
          />
        </label>
        <p className="setup-help">
          Вводь лише дозволені адреси суперників. У списку виключень мають бути
          всі адреси організатора. Готовий скрипт запускається лише для
          збереженої відповідної версії сервісу. Випадкові скрипти з інтернету
          не запускаються.
        </p>
        <p className="setup-help">
          Типово — 1000 найпоширеніших TCP-портів на хост, без розширення скану.
          Для іншого набору введи порти або діапазон. Можна кілька IP через
          пробіл, до 256 адрес за запуск. Відомі адреси організатора та власного
          REDLINE виключаються автоматично. Понад 128 знайдених портів зупиняють
          запуск, але знайдене зберігається — решту перевіряй вужчим діапазоном.
        </p>
      </details>
      {state && (
        <div className="network-scan-result" aria-live="polite">
          <Badge tone={state.status === "Succeeded" ? "green" : "amber"}>
            {state.status === "Running"
              ? phases[state.phase] || "Сканування"
              : labels[state.status] || state.status}
          </Badge>
          <span>
            {" "}
            Перевірено {state.completed || 0} / {state.total || "…"}; знайдено
            портів: {state.results.length}
          </span>
          {state.status !== "Running" &&
            state.results.length > 0 &&
            (state.check_services ? (
              <p className="operator-next">
                {nativeView
                  ? "Нижче — звіти по кожному сервісу. Вибери sqlmap або Nuclei, щоб побачити результат."
                  : "Далі: біля сервісу натисни «Подивитися відповідь». Відповідь можна прочитати й скопіювати."}
              </p>
            ) : (
              <div className="operator-next">
                <p>
                  Сервіси знайдено, але ще не перевірено. Натисни кнопку нижче.
                </p>
                <Button
                  kind="primary"
                  disabled={running || !state.scope}
                  onClick={() => {
                    setScope(state.scope);
                    start(true, state.scope);
                  }}
                >
                  Запустити перевірку сервісів
                </Button>
              </div>
            ))}
          {state.ports_per_host && (
            <p className="setup-help">
              {state.port_profile === "top1000"
                ? "Топ-1000 TCP"
                : `Порти: ${state.port_spec}`}
              {" · "}
              {state.ports_per_host} портів на хост.
            </p>
          )}
          {state.status === "Running" && (
            <progress
              aria-label="Прогрес сканування"
              value={state.completed || 0}
              max={state.total || 1}
            />
          )}
          {!!state.excluded_hosts && (
            <p className="setup-help">
              Виключено захищених адрес: {state.excluded_hosts}.
            </p>
          )}
          {!!state.unresponsive_hosts && (
            <p className="setup-help">
              Без відповіді на початкові проби: {state.unresponsive_hosts}.
              Їхній стан залишається невідомим.
            </p>
          )}
          {state.error && <p className="setup-help">{state.error}</p>}
          {state.status !== "Running" && !state.results.length && (
            <p>Відкритих портів у межах перевірки не знайдено.</p>
          )}
          {!!state.results.length &&
            (nativeView ? (
              <div className="service-results">
                {state.results.map((result: any) => (
                  <ServiceCard
                    key={`${result.host}:${result.port}`}
                    result={result}
                  />
                ))}
              </div>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>Порт</th>
                      <th>Сервіс</th>
                      <th>Що визначено</th>
                      {state.check_services && <th>Що вийшло</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {state.results.map((result: any) => (
                      <tr key={`${result.host}:${result.port}`}>
                        <td className="mono">{result.host}</td>
                        <td>{result.port}</td>
                        <td>
                          {result.purpose === "ssh"
                            ? "SSH"
                            : result.protocol.toUpperCase()}
                        </td>
                        <td>
                          {["http", "https"].includes(result.protocol) && (
                            <NativeScanners
                              host={result.host}
                              port={result.port}
                              runs={result.assessment?.native_runs}
                              urls={result.assessment?.discovered_urls}
                            />
                          )}
                          {result.title ? (
                            <p>Сторінка: {result.title}</p>
                          ) : (
                            result.banner || "TCP-з'єднання прийняте"
                          )}
                          {result.native_fingerprint && (
                            <p>
                              httpx: HTTP {result.native_fingerprint.status} ·{" "}
                              {result.native_fingerprint.server} ·{" "}
                              {result.native_fingerprint.technologies?.join(
                                ", ",
                              ) || "технології не розпізнано"}
                            </p>
                          )}
                          {result.product && (
                            <p>
                              <strong>
                                {result.technologies?.[0]?.source === "server"
                                  ? "HTTP-сервер: "
                                  : "ПЗ у відповіді: "}
                                {result.product}{" "}
                                {result.version || "— версію не показує"}
                              </strong>
                            </p>
                          )}
                          {!!result.technologies?.length && (
                            <details>
                              <summary>Як визначено сервіс і версії</summary>
                              {result.technologies.map((tech: any) => (
                                <p key={tech.product}>
                                  {tech.product}:{" "}
                                  {tech.version || "версія невідома"} ·{" "}
                                  {tech.source}: <code>{tech.evidence}</code>
                                </p>
                              ))}
                              <p>
                                Це дані, які повідомив сервіс. Вони ще не
                                доводять наявність вразливості.
                              </p>
                            </details>
                          )}
                        </td>
                        {state.check_services && (
                          <td>
                            {!result.assessment && (
                              <span>Ще не перевірено</span>
                            )}
                            {result.assessment?.status === "Running" && (
                              <p>Перевіряю…</p>
                            )}
                            {result.assessment?.detail && (
                              <p>{result.assessment.detail}</p>
                            )}
                            {result.assessment?.web_map && (
                              <WebMap map={result.assessment.web_map} />
                            )}
                            {result.assessment?.run_id && (
                              <RunAnswer
                                key={result.assessment.run_id}
                                runId={result.assessment.run_id}
                              />
                            )}
                            {result.assessment &&
                              !result.assessment.native_runs && (
                                <p>
                                  Нових флагів:{" "}
                                  {result.assessment.flags_new || 0}
                                </p>
                              )}
                            {!result.assessment?.native_runs && (
                              <details open={!simple}>
                                <summary>Що саме перевірено</summary>
                                {result.assessment?.checks
                                  ?.filter(
                                    (c: any) => c.state !== "NotConfirmed",
                                  )
                                  .map((check: any) => (
                                    <MethodResult
                                      key={check.id}
                                      check={check}
                                      label={
                                        checkLabels[check.state] ||
                                        "Не завершено"
                                      }
                                    />
                                  ))}
                                {!!result.assessment?.checks?.some(
                                  (c: any) => c.state === "NotConfirmed",
                                ) && (
                                  <details>
                                    <summary>
                                      Без знайденої ознаки (
                                      {
                                        result.assessment.checks.filter(
                                          (c: any) =>
                                            c.state === "NotConfirmed",
                                        ).length
                                      }
                                      )
                                    </summary>
                                    {result.assessment.checks
                                      .filter(
                                        (c: any) => c.state === "NotConfirmed",
                                      )
                                      .map((check: any) => (
                                        <MethodResult
                                          key={check.id}
                                          check={check}
                                          label={checkLabels[check.state]}
                                        />
                                      ))}
                                  </details>
                                )}
                                {result.assessment?.library_auto && (
                                  <details>
                                    <summary>
                                      Автоматично перевірено з бібліотеки:{" "}
                                      {result.assessment.library_auto.tested}
                                    </summary>
                                    <p>
                                      {result.assessment.library_auto.message}
                                    </p>
                                    <p>
                                      Сумісних:{" "}
                                      {result.assessment.library_auto
                                        .eligible ?? "—"}
                                      ; виконано:{" "}
                                      {result.assessment.library_auto.tested};
                                      відкладено через ліміт:{" "}
                                      {result.assessment.library_auto
                                        .deferred || 0}
                                      .
                                    </p>
                                    {!!result.assessment.library_auto
                                      .deferred && (
                                      <p>
                                        Повтори перевірку IP, щоб першими
                                        виконалися відкладені перевірки.
                                      </p>
                                    )}
                                    {result.assessment.library_auto.skipped.map(
                                      (entry: any) => (
                                        <p key={entry.id}>
                                          {entry.title}: {entry.reason}
                                        </p>
                                      ),
                                    )}
                                    {!result.assessment.library_auto.tested && (
                                      <p>
                                        Готової простої перевірки для цього
                                        сервісу не знайшлося.
                                      </p>
                                    )}
                                  </details>
                                )}
                                {!!result.assessment?.library?.length && (
                                  <details>
                                    <summary>
                                      Схожі записи з бібліотеки (
                                      {result.assessment.library.length})
                                    </summary>
                                    {result.assessment.library.map(
                                      (entry: any) => (
                                        <LibraryEntry
                                          key={entry.id}
                                          entry={entry}
                                        />
                                      ),
                                    )}
                                  </details>
                                )}
                              </details>
                            )}
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}
        </div>
      )}
    </div>
  );
}
