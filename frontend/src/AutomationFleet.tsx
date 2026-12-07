import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Pause, Play, Plus, Radio, Shield } from "lucide-react";
import { api, type Doc } from "./api";
import { action, Badge, Button, Empty, Section, useDocs } from "./ui";

export function AutomationFleet() {
  const { data: cfg } = useQuery<any>({
    queryKey: ["settings"],
    queryFn: () => api("/settings"),
  });
  const { data: campaigns = [] } = useQuery<any[]>({
    queryKey: ["campaigns"],
    queryFn: () => api("/automation/campaigns"),
    refetchInterval: 1500,
  });
  const { data: targets = [] } = useQuery<any[]>({
    queryKey: ["targets"],
    queryFn: () => api("/automation/targets"),
    refetchInterval: 3000,
  });
  const { data: jobs = [] } = useQuery<Doc[]>({
    queryKey: ["fleet-jobs"],
    queryFn: () => api("/automation/jobs"),
    refetchInterval: 1500,
  });
  const { data: scripts = [] } = useDocs("scripts");
  const [targetText, setTargetText] = useState(""),
    [name, setName] = useState(""),
    [script, setScript] = useState(""),
    [service, setService] = useState(""),
    [priority, setPriority] = useState(false),
    [review, setReview] = useState("");
  const importTargets = async () => {
    const rows = targetText
      .trim()
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    const data = rows
      .map((row, i) => {
        const parts = row.split(",").map((v) => v.trim());
        if (i === 0 && parts[0].toLowerCase() === "team") return null;
        if (parts.length < 3)
          throw Error("CSV columns: team,host,service,rank");
        return {
          team: parts[0],
          host: parts[1],
          service: parts[2],
          rank: parts[3] ? Number(parts[3]) : null,
        };
      })
      .filter(Boolean);
    return api("/automation/targets", "POST", { targets: data });
  };
  return (
    <>
      <Section
        label="ROUND CAMPAIGNS / DETERMINISTIC AUTOMATION"
        aside={<Badge>NO LLM · ONE JOB PER TARGET / ROUND</Badge>}
      >
        <div className="operations-note game-note">
          <Shield size={17} />
          <div>
            <strong>Від перевіреного скрипта до автоматичної здачі</strong>
            <span>
              Кампанія передає ADCC_TARGET_JSON, ADCC_INPUT_JSON та ADCC_ROUND.
              SDK має дозвіл лише на свою ціль; ліміти й scope перевіряються для
              кожного запиту. Секрети API організаторів у worker не передаються.
            </span>
          </div>
        </div>
        <div className="inline-form">
          <label>
            Назва кампанії
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label>
            Підготовлений script project
            <select value={script} onChange={(e) => setScript(e.target.value)}>
              <option value="">Виберіть скрипт</option>
              {scripts.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Ігровий сервіс
            <select
              value={service}
              onChange={(e) => setService(e.target.value)}
            >
              <option value="">Виберіть сервіс</option>
              {cfg?.game_services?.map((s: any) => (
                <option key={s.name} value={s.name}>
                  {s.name} / {s.port}
                </option>
              ))}
            </select>
          </label>
          <Button
            disabled={!name || !script || !service}
            kind="primary"
            onClick={() =>
              action(
                () =>
                  api("/automation/campaigns", "POST", {
                    name,
                    script_id: +script,
                    service,
                    prioritize_rank: priority,
                    timeout: 120,
                  }),
                "Campaign created; review its source before enabling",
              )
            }
          >
            <Plus size={14} />
            Створити
          </Button>
        </div>
        <div className="form">
          <label className="checkbox">
            <input
              type="checkbox"
              checked={priority}
              onChange={(e) => setPriority(e.target.checked)}
            />
            Пріоритет вищим командам за імпортованим rank. Бонус у формулі балів
            не припускається.
          </label>
        </div>
        <table>
          <thead>
            <tr>
              <th>CAMPAIGN</th>
              <th>SCRIPT / REVIEW</th>
              <th>MODE / STATE</th>
              <th>CONTROL</th>
            </tr>
          </thead>
          <tbody>
            {campaigns.map((c) => (
              <tr key={c.id}>
                <td>
                  {c.name}
                  <small className="dim"> / {c.body.service}</small>
                </td>
                <td>
                  <button
                    className="text-btn"
                    onClick={() =>
                      setReview(
                        JSON.stringify(
                          scripts.find((s) => s.id === c.body.script_id)
                            ?.body || {},
                          null,
                          2,
                        ),
                      )
                    }
                  >
                    #{c.body.script_id} · {c.current_digest?.slice(0, 12)} ·
                    Переглянути код
                  </button>
                  {c.body.blocked && <p className="red">{c.body.blocked}</p>}
                </td>
                <td>
                  <Badge tone={c.body.enabled ? "green" : "muted"}>
                    {c.body.enabled ? "ENABLED" : "PAUSED"}
                  </Badge>
                </td>
                <td className="inline">
                  <Button
                    disabled={c.body.enabled}
                    onClick={() => {
                      if (
                        window.confirm(
                          "Код переглянуто? Увімкнути цю версію для дозволених цілей поточного середовища?",
                        )
                      )
                        action(
                          () =>
                            api(
                              `/automation/campaigns/${c.id}/approve`,
                              "POST",
                              { confirmed: true },
                            ),
                          "Exact source approved; round campaign enabled",
                        );
                    }}
                  >
                    <Check size={13} />
                    Підтвердити й увімкнути
                  </Button>
                  <Button
                    disabled={!c.body.enabled}
                    onClick={() =>
                      action(
                        () =>
                          api(`/automation/campaigns/${c.id}/pause`, "POST"),
                        "Campaign paused and its active runs stopped",
                      )
                    }
                  >
                    <Pause size={13} />
                    Pause
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!campaigns.length && (
          <Empty>
            Немає активних кампаній. Додай IP або CIDR у налаштуванні мережі та
            підготуй script project для знайденого сервісу.
          </Empty>
        )}
        {review && (
          <div className="form">
            <pre className="output-box">{review}</pre>
            <Button onClick={() => setReview("")}>Закрити перегляд</Button>
          </div>
        )}
      </Section>
      <details className="options">
        <summary>TARGET INVENTORY — цілі зі сканера або CSV</summary>
        <div className="form">
          <p>
            CSV: team,host,service,rank. Імпорт не виконує мережевих запитів.
            Сервіс має бути в game_services, IP — у дозволеному ігровому scope;
            інфраструктура організаторів відхиляється.
          </p>
          <textarea
            aria-label="Target CSV"
            rows={5}
            value={targetText}
            onChange={(e) => setTargetText(e.target.value)}
            placeholder="team,host,service,rank"
          />
          <Button
            disabled={!targetText.trim() || cfg?.mode !== "live"}
            onClick={() =>
              action(
                importTargets,
                "Declared targets imported; no probes executed",
              )
            }
          >
            <Plus size={14} />
            Імпортувати цілі
          </Button>
          <table>
            <thead>
              <tr>
                <th>TEAM</th>
                <th>HOST / PORT</th>
                <th>SERVICE</th>
                <th>RANK</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id}>
                  <td>{t.body.team}</td>
                  <td className="mono">
                    {t.body.host}:{t.body.port}
                  </td>
                  <td>{t.body.service}</td>
                  <td>{t.body.rank ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
      <Section label="PERSISTED TARGET JOBS">
        <table>
          <thead>
            <tr>
              <th>ROUND</th>
              <th>TARGET</th>
              <th>CAMPAIGN / RUN</th>
              <th>STATE</th>
            </tr>
          </thead>
          <tbody>
            {jobs.slice(0, 60).map((j) => (
              <tr key={j.id}>
                <td>{j.body.round}</td>
                <td className="mono">{j.body.target_key}</td>
                <td>
                  #{j.body.campaign_id} /{" "}
                  {j.body.run_id ? "run #" + j.body.run_id : "waiting"}
                </td>
                <td>
                  <Badge
                    tone={
                      j.body.status === "Succeeded"
                        ? "green"
                        : j.body.status === "Failed"
                          ? "red"
                          : "muted"
                    }
                  >
                    {j.body.status}
                  </Badge>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!jobs.length && (
          <Empty>
            Завдання створюються з оголошених ігрових цілей. Старі queued jobs
            не запускаються в новому раунді.
          </Empty>
        )}
      </Section>
    </>
  );
}
