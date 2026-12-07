import { useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  BookOpen,
  Check,
  FileCode,
  Plus,
  Search,
  Shield,
  Square,
  Upload,
} from "lucide-react";
import { api } from "./api";
import { NetworkDiscovery } from "./NetworkDiscovery";
import { ScriptLibrary } from "./ScriptLibrary";
import { action, Badge, Button, Empty, Section, useDocs } from "./ui";

export function PreparationPanel({ simple = false }: { simple?: boolean }) {
  const { data: targets = [] } = useQuery<any[]>({
    queryKey: ["targets"],
    queryFn: () => api("/automation/targets"),
    refetchInterval: 2000,
  });
  const { data: scans = [] } = useQuery<any[]>({
    queryKey: ["discovery"],
    queryFn: () => api("/preparation/scans"),
    refetchInterval: 1500,
  });
  const { data: scripts = [] } = useDocs("scripts");
  const [selected, setSelected] = useState(0),
    [csv, setCSV] = useState(""),
    [format, setFormat] = useState("nmap"),
    [path, setPath] = useState("/"),
    [field, setField] = useState(""),
    [script, setScript] = useState(""),
    [extraPaths, setExtraPaths] = useState("/admin"),
    [created, setCreated] = useState("");
  const file = useRef<HTMLInputElement>(null);
  const { data: advice } = useQuery<any>({
    queryKey: ["recommendations", selected, targets],
    queryFn: () => api("/preparation/recommendations/" + selected),
    enabled: !!selected,
  });
  const observation = advice?.observation || {};
  const { data: verified, refetch: refetchVerify } = useQuery<any>({
    queryKey: ["verification", selected],
    queryFn: () => api("/preparation/verification/" + selected),
    enabled: !!selected,
  });
  const report = verified?.verification || {};
  async function importTargets() {
    const rows = csv
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line, i) => {
        const p = line.split(",").map((v) => v.trim());
        if (i === 0 && p[0].toLowerCase() === "team") return null;
        if (p.length < 3)
          throw Error("CSV: team,host,service,rank — сервіс як у Settings");
        return {
          team: p[0],
          host: p[1],
          service: p[2],
          rank: p[3] ? Number(p[3]) : null,
        };
      })
      .filter(Boolean);
    return api("/automation/targets", "POST", { targets: rows });
  }
  return (
    <Section
      label={
        simple
          ? "IP → ПЕРЕВІРКА → ВІДПОВІДЬ"
          : "DISCOVERY → MATCH → PREPARED SCRIPT"
      }
      aside={<Badge>LOCAL RULES · NO AI</Badge>}
    >
      <NetworkDiscovery simple={simple} />
      <details open={!simple}>
        <summary>Бібліотека й ручні інструменти</summary>
        <ScriptLibrary />
        <details className="form">
          <summary>CSV-імпорт цілей вручну</summary>
          <p className="muted">
            Лише видані ігрові адреси й імена сервісів із Settings. Імпорт не
            надсилає мережевих запитів.
          </p>
          <textarea
            aria-label="Declared targets CSV"
            rows={3}
            value={csv}
            onChange={(e) => setCSV(e.target.value)}
            placeholder="team,host,service,rank"
          />
          <Button
            disabled={!csv.trim()}
            onClick={() =>
              action(importTargets, "Цілі імпортовано; запити не виконувались")
            }
          >
            <Plus size={13} />
            Імпортувати цілі
          </Button>
        </details>
        <div className="form">
          <div className="toolbar">
            <select
              aria-label="Discovery target"
              value={selected}
              onChange={(e) => {
                setSelected(+e.target.value);
                setCreated("");
              }}
            >
              <option value={0}>Оберіть ціль…</option>
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.body.team} / {t.body.service} / {t.body.host}:{t.body.port}
                </option>
              ))}
            </select>
            <Button
              disabled={
                !targets.length ||
                scans.some((s) => s.body.status === "Running")
              }
              onClick={() =>
                action(
                  () =>
                    api("/preparation/scan", "POST", {
                      target_ids: targets
                        .filter((t) => t.body.enabled)
                        .slice(0, 32)
                        .map((t) => t.id),
                      path: "/",
                    }),
                  "Перевірку розпочато: максимум один запит на сервіс",
                )
              }
            >
              <Search size={14} />
              Перевірити сервіси (до 32)
            </Button>
            <select
              aria-label="Scan import format"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
            >
              <option value="nmap">Nmap XML</option>
              <option value="sqlmap">sqlmap log</option>
            </select>
            <Button
              disabled={format === "sqlmap" && !selected}
              onClick={() => file.current?.click()}
            >
              <Upload size={14} />
              Імпортувати скан
            </Button>
            <input
              ref={file}
              hidden
              type="file"
              accept={format === "nmap" ? ".xml" : ".log,.txt"}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f)
                  action(async () => {
                    if (f.size > 1048576) throw Error("Файл перевищує 1 MiB");
                    const body = new FormData();
                    body.append("file", f);
                    const response = await fetch(
                      `/api/preparation/import?format=${format}${selected ? "&target_id=" + selected : ""}`,
                      {
                        method: "POST",
                        headers: { "X-Center-Request": "1" },
                        body,
                      },
                    );
                    const data = await response.json();
                    if (!response.ok) throw Error(data.detail);
                    return data;
                  }, "Спостереження імпортовано локально");
                e.target.value = "";
              }}
            />
          </div>
          <p className="setup-help">
            HTTP: один GET /. TCP: читання банера. Лише оголошені порти й
            спільний ліміт запитів, без переходів за redirect. sqlmap тут
            імпортує результати; запуск його payload не відбувається.
          </p>
          {scans.slice(0, 3).map((s) => (
            <div className="inline" key={s.id}>
              <Badge tone={s.body.status === "Failed" ? "red" : "muted"}>
                {s.body.status}
              </Badge>
              <span>
                Перевірка #{s.id} · {s.body.completed}/{s.body.targets.length}
              </span>
              {s.body.status === "Running" && (
                <Button
                  onClick={() =>
                    action(
                      () => api(`/preparation/scans/${s.id}/cancel`, "POST"),
                      "Перевірку зупинено",
                    )
                  }
                >
                  <Square size={12} />
                  Зупинити
                </Button>
              )}
            </div>
          ))}
          {selected > 0 && (
            <>
              <div className="operations-note">
                <Shield size={16} />
                <div>
                  <strong>
                    {observation.product || "Продукт ще не визначено"}{" "}
                    {observation.version || ""}
                  </strong>
                  <span>
                    {observation.source ||
                      "Оберіть перевірку або імпортуйте скан"}{" "}
                    · заявлена версія потребує перевірки; збіг не доводить
                    вразливості.
                  </span>
                </div>
              </div>
              {observation.parameter && (
                <p className="mono">
                  sqlmap parameter: {observation.parameter} · DBMS:{" "}
                  {observation.dbms || "—"}
                </p>
              )}
              {observation.findings?.map((f: any, i: number) => (
                <p className="mono" key={i}>
                  {f.field}: {f.value}
                </p>
              ))}
              <div className="operations-note">
                <Shield size={16} />
                <div>
                  <strong>Перевірки без експлуатації</strong>
                  <span>
                    GET-заголовки, відкриті шляхи й локальні PoC Exploit-DB.
                    Брутфорсу немає; версія — доказ, не вирок.
                  </span>
                </div>
              </div>
              <div className="toolbar">
                <input
                  aria-label="Extra paths to verify"
                  value={extraPaths}
                  onChange={(e) => setExtraPaths(e.target.value)}
                  placeholder="/admin,/api"
                />
                <Button
                  onClick={() =>
                    action(async () => {
                      const data = await api("/preparation/verify", "POST", {
                        target_id: selected,
                        paths: extraPaths
                          .split(",")
                          .map((p) => p.trim())
                          .filter(Boolean),
                      });
                      await refetchVerify();
                      return data;
                    }, "Перевірки виконано; запити read-only")
                  }
                >
                  <Search size={13} /> Перевірити
                </Button>
                {report.requests !== undefined && (
                  <Badge>{report.requests} GET</Badge>
                )}
                {!!report.pocs?.length && (
                  <Badge tone="red">{report.pocs.length} PoC</Badge>
                )}
              </div>
              {report.checks?.map((c: any, i: number) => (
                <p className="mono" key={"c" + i}>
                  <Badge
                    tone={
                      c.severity === "medium"
                        ? "red"
                        : c.severity === "low"
                          ? "amber"
                          : "muted"
                    }
                  >
                    {c.severity}
                  </Badge>{" "}
                  {c.path} → {c.status}
                  {c.missing_headers?.length
                    ? " · бракує: " + c.missing_headers.join(", ")
                    : ""}
                  {c.note ? " · " + c.note : ""}
                </p>
              ))}
              {report.pocs?.map((p: any) => (
                <details key={p.id}>
                  <summary>
                    <Badge tone="amber">PoC #{p.id}</Badge> {p.description}
                    {p.verified === "1" ? " · verified" : ""}
                  </summary>
                  <p className="mono">{p.file}</p>
                  <Button
                    onClick={() =>
                      action(async () => {
                        const text = await api("/preparation/pocs/" + p.id);
                        const blob = new Blob([text.text], {
                          type: "text/plain",
                        });
                        window.open(URL.createObjectURL(blob), "_blank");
                      }, "PoC відкрито локально")
                    }
                  >
                    <FileCode size={13} /> Показати код
                  </Button>
                </details>
              ))}
              {report.notes?.map((n: string, i: number) => (
                <p className="muted" key={"n" + i}>
                  {n}
                </p>
              ))}
              <div className="setup-grid">
                <label>
                  2 / Відомий шлях запиту (з query)
                  <input
                    aria-label="Template request path"
                    value={path}
                    onChange={(e) => setPath(e.target.value)}
                    placeholder="/"
                  />
                </label>
                <div className="field-actions">
                  <Button
                    disabled={!observation.path}
                    onClick={() => setPath(observation.path)}
                  >
                    <Check size={13} />
                    Підставити шлях зі звіту
                  </Button>
                </div>
                <label>
                  JSON field (лише для JSON-шаблону)
                  <input
                    aria-label="Template JSON field"
                    value={field}
                    onChange={(e) => setField(e.target.value)}
                    placeholder="Шлях поля з фактичної відповіді"
                  />
                </label>
              </div>
              <div className="template-grid">
                {advice?.templates.map((t: any) => (
                  <div key={t.id}>
                    <strong>{t.name}</strong>
                    <p className="muted">{t.description}</p>
                    <Button
                      disabled={t.id === "json-field" && !field}
                      onClick={() =>
                        action(async () => {
                          const doc = await api(
                            "/preparation/instantiate",
                            "POST",
                            {
                              target_id: selected,
                              template_id: t.id,
                              path,
                              json_field: field,
                            },
                          );
                          window.dispatchEvent(
                            new CustomEvent("adcc:open-project", {
                              detail: doc,
                            }),
                          );
                          setCreated(
                            `Створено «${doc.name}», #${doc.id}. Відкрийте проєкт у редакторі нижче; для запиту увімкніть Scoped network.`,
                          );
                        }, "Проєкт створено з SDK та підставленою ціллю")
                      }
                    >
                      <FileCode size={13} />
                      Створити проєкт
                    </Button>
                  </div>
                ))}
              </div>
              {created && (
                <p className="setup-help" role="status">
                  {created}
                </p>
              )}
              <details>
                <summary>
                  3 / Підібрати власний перевірений скрипт за точною версією
                </summary>
                {advice?.matched_scripts.map((s: any) => (
                  <p key={s.binding_id}>
                    <Badge tone="green">MATCH</Badge> #{s.script_id} {s.name} ·{" "}
                    {s.basis}
                    <Button
                      disabled={!scripts.some((p) => p.id === s.script_id)}
                      onClick={() => {
                        const project = scripts.find(
                          (p) => p.id === s.script_id,
                        );
                        if (project)
                          window.dispatchEvent(
                            new CustomEvent("adcc:open-project", {
                              detail: project,
                            }),
                          );
                      }}
                    >
                      <FileCode size={13} /> Відкрити PoC
                    </Button>
                  </p>
                ))}
                {!advice?.matched_scripts.length && (
                  <p className="muted">
                    Точних збігів у локальній бібліотеці немає. Універсального
                    експлойта за банером не існує.
                  </p>
                )}
                <div className="toolbar">
                  <select
                    aria-label="Bind script to version"
                    value={script}
                    onChange={(e) => setScript(e.target.value)}
                  >
                    <option value="">Власний скрипт…</option>
                    {scripts.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name}
                      </option>
                    ))}
                  </select>
                  <Button
                    disabled={
                      !script || !observation.product || !observation.version
                    }
                    onClick={() =>
                      action(
                        () =>
                          api("/preparation/bindings", "POST", {
                            script_id: +script,
                            product: observation.product,
                            version: observation.version,
                            protocol: advice.target.body.protocol,
                          }),
                        "Правило точного підбору збережено; кампанію не увімкнено",
                      )
                    }
                  >
                    <Plus size={13} />
                    Запам'ятати відповідність
                  </Button>
                </div>
              </details>
            </>
          )}
          {!targets.length && (
            <Empty>Введи IP у поле вище й натисни «Перевірити IP».</Empty>
          )}
        </div>
      </details>
    </Section>
  );
}

export function PreparedKnowledge() {
  const [query, setQuery] = useState("");
  const { data } = useQuery<any>({
    queryKey: ["prepared-knowledge", query],
    queryFn: () => api("/preparation/knowledge?q=" + encodeURIComponent(query)),
  });
  return (
    <Section
      label="ПІДГОТОВЛЕНИЙ ЛОКАЛЬНИЙ ДОВІДНИК"
      aside={<Badge>OFFLINE · NO LLM</Badge>}
    >
      <div className="form">
        <input
          aria-label="Search prepared knowledge"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="nmap, sqlmap, Python, SLA, шаблони, запис екранів…"
        />
        {data?.articles.map((article: any) => (
          <details className="handbook-article" key={article.id}>
            <summary>
              <BookOpen size={14} />
              {article.title}
            </summary>
            <p className="muted">{article.tags.join(" / ")}</p>
            <div className="handbook-text">{article.text}</div>
            {article.sources?.map((source: string) => (
              <p key={source}>
                <a href={source} target="_blank" rel="noreferrer">
                  Офіційна документація
                </a>
              </p>
            ))}
          </details>
        ))}
        {!data?.articles.length && (
          <Empty>Збігів немає. Спробуйте назву інструмента або термін.</Empty>
        )}
      </div>
    </Section>
  );
}
