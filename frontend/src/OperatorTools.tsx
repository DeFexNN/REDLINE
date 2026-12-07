import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  BookOpen,
  Check,
  FileCode,
  Plus,
  Play,
  Save,
  Search,
  Shield,
  Trash2,
} from "lucide-react";
import { api, type Doc } from "./api";
import {
  action,
  Badge,
  Button,
  Empty,
  qc,
  Section,
  toastGlobal,
  useDocs,
} from "./ui";
import {
  navigate,
  openProject,
  sendPatch,
  sendRecipe,
  takeRecipe,
} from "./handoff";

export function ContextHelp({ topic }: { topic: string }) {
  const { data } = useQuery<any>({
    queryKey: ["operator-help", topic],
    queryFn: () => api("/operator/help?topic=" + encodeURIComponent(topic)),
  });
  return (
    <details className="context-help">
      <summary>
        <BookOpen size={13} /> Інструкція для цього кроку
      </summary>
      {data?.articles.map((a: any) => (
        <details key={a.id}>
          <summary>{a.title}</summary>
          <p className="handbook-text">{a.text}</p>
        </details>
      ))}
    </details>
  );
}

export function RunDiagnostics({ runId }: { runId?: number }) {
  const { data } = useQuery<any>({
    queryKey: ["run-diagnostics", runId],
    queryFn: () => api(`/operator/runs/${runId}/diagnostics`),
    enabled: !!runId,
    refetchInterval: runId ? 2000 : false,
  });
  if (!data) return null;
  const labels: Record<string, string> = {
    stdout_bytes: "Отримано байтів",
    stderr_bytes: "Діагностика, байтів",
    matches: "Збіги regex",
    new: "Нові прапори",
    duplicate: "Повтори",
    invalid: "Відхилено форматом",
    macro_sent: "Команд передано",
    network_requests: "Запитів SDK",
    parser_error: "Помилки regex",
  };
  return (
    <details className="options run-diagnostics" open>
      <summary>
        Діагностика запуску #{runId} · {data.status}
      </summary>
      <div className="form">
        <div className="metric-chips">
          {Object.entries(data.metrics).map(([key, value]) => (
            <Badge key={key}>
              {labels[key] || key}: {String(value)}
            </Badge>
          ))}
          {Object.entries(data.flags).map(([key, value]) => (
            <Badge key={key}>
              {key}: {String(value)}
            </Badge>
          ))}
        </div>
        {data.issues.map((issue: any) => (
          <div className="operator-issue" key={issue.code}>
            <strong>{issue.title}</strong>
            <p>{issue.detail}</p>
            <Button onClick={() => navigate(issue.page)}>
              Відкрити потрібний розділ
            </Button>
          </div>
        ))}
        {!data.issues.length && (
          <p>Додаткових блокерів за підготовленими правилами не виявлено.</p>
        )}
        <ContextHelp topic="diagnostic" />
      </div>
    </details>
  );
}

export function QuickCampaign({ runId }: { runId?: number }) {
  const [opened, setOpened] = useState(false),
    [service, setService] = useState(""),
    [confirmed, setConfirmed] = useState(false),
    [created, setCreated] = useState<any>(null),
    [busy, setBusy] = useState(false);
  const { data, error } = useQuery<any>({
    queryKey: ["quick-campaign", runId],
    queryFn: () => api(`/operator/runs/${runId}/campaign-preview`),
    enabled: !!runId && opened,
  });
  useEffect(() => {
    setOpened(false);
    setConfirmed(false);
    setCreated(null);
  }, [runId]);
  return (
    <details
      className="options"
      open={opened}
      onToggle={(e) => setOpened(e.currentTarget.open)}
    >
      <summary>Повторювати успішний запуск щораунду</summary>
      <div className="form">
        {error && <p className="grep-error">{String(error)}</p>}
        {data && (
          <>
            <p>
              {data.eligible
                ? `Проєкт «${data.script.name}», версія ${data.script.revision}. Параметри запуску будуть скопійовані зашифрованими.`
                : data.reason}
            </p>
            <label>
              Сервіс кампанії
              <select
                aria-label="Quick campaign service"
                value={service}
                onChange={(e) => setService(e.target.value)}
              >
                <option value="">Оберіть сервіс</option>
                {data.services.map((s: any) => (
                  <option key={s.name} value={s.name}>
                    {s.name} / {s.port}
                  </option>
                ))}
              </select>
            </label>
            <details>
              <summary>Переглянути точний код і parser</summary>
              <pre className="output-box">
                {JSON.stringify(data.script.body, null, 2)}
              </pre>
            </details>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
              />{" "}
              Код і сервіс переглянуто
            </label>
            <Button
              disabled={
                !data.eligible || !service || !confirmed || busy || !!created
              }
              onClick={async () => {
                setBusy(true);
                const result = await action(() =>
                  api(`/operator/runs/${runId}/campaign`, "POST", {
                    name: data.script.name + " · щораунду",
                    service,
                    confirmed,
                    script_digest: data.script_digest,
                    scope_digest: data.scope_digest,
                  }),
                );
                if (result) setCreated(result);
                setBusy(false);
              }}
            >
              <Save size={13} /> Створити кампанію з цього запуску
            </Button>
            {created && (
              <p role="status">
                Кампанію #{created.id} створено.{" "}
                <Button onClick={() => navigate(8)}>
                  Переглянути й увімкнути
                </Button>
              </p>
            )}
          </>
        )}
        <ContextHelp topic="campaign" />
      </div>
    </details>
  );
}

type Step = {
  name: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body_kind: string;
  body: string;
  captures: any[];
  statuses: number[];
  emit: boolean;
  emit_field: string;
};
const newStep = (): Step => ({
  name: "Запит",
  method: "GET",
  path: "/",
  headers: {},
  body_kind: "none",
  body: "",
  captures: [],
  statuses: [200],
  emit: true,
  emit_field: "",
});

export function Pairs({
  value,
  onChange,
  label,
}: {
  value: Record<string, string>;
  onChange: (value: Record<string, string>) => void;
  label: string;
}) {
  const rows = Object.entries(value);
  return (
    <div className="pair-editor">
      <span className="muted">{label}</span>
      {rows.map(([key, val], i) => (
        <div className="operator-row" key={i}>
          <input
            aria-label={`${label} name ${i + 1}`}
            value={key}
            placeholder="Ім'я"
            onChange={(e) => {
              const next = [...rows];
              next[i] = [e.target.value, val];
              onChange(Object.fromEntries(next));
            }}
          />
          <input
            aria-label={`${label} value ${i + 1}`}
            value={val}
            placeholder="Значення або {{VARIABLE}}"
            onChange={(e) => onChange({ ...value, [key]: e.target.value })}
          />
          <Button
            onClick={() =>
              onChange(Object.fromEntries(rows.filter((_, n) => n !== i)))
            }
          >
            <Trash2 size={13} />
          </Button>
        </div>
      ))}
      <Button
        onClick={() => onChange({ ...value, ["NEW_" + (rows.length + 1)]: "" })}
      >
        <Plus size={13} /> Додати поле
      </Button>
    </div>
  );
}

export function HttpBuilder({ onCreated }: { onCreated?: (doc: Doc) => void }) {
  const { data: targets = [] } = useQuery<any[]>({
    queryKey: ["targets"],
    queryFn: () => api("/automation/targets"),
    refetchInterval: 3000,
  });
  const { data: cfg } = useQuery<any>({
    queryKey: ["settings"],
    queryFn: () => api("/settings"),
  });
  const [targetId, setTargetId] = useState(""),
    [name, setName] = useState("HTTP сценарій"),
    [steps, setSteps] = useState<Step[]>([newStep()]),
    [importText, setImportText] = useState(""),
    [suggested, setSuggested] = useState<any[]>([]),
    [variables, setVariables] = useState<Record<string, string>>({}),
    [bindings, setBindings] = useState<Record<string, string>>({}),
    [preview, setPreview] = useState<any>(null),
    [regression, setRegression] = useState<any>(null),
    [normalSteps, setNormalSteps] = useState("1"),
    [attackSteps, setAttackSteps] = useState("2"),
    [marker, setMarker] = useState(""),
    [forbidden, setForbidden] = useState(""),
    [attackStatuses, setAttackStatuses] = useState("200,400,401,403,404"),
    [sourceFile, setSourceFile] = useState("service.py"),
    [appName, setAppName] = useState("app"),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const flow = () => ({
    target_id: +targetId,
    name,
    steps,
    variables,
    secret_bindings: bindings,
  });
  useEffect(() => {
    setPreview(null);
    setRegression(null);
  }, [targetId, name, steps, variables, bindings]);
  useEffect(() => {
    setRegression(null);
  }, [
    normalSteps,
    attackSteps,
    marker,
    forbidden,
    attackStatuses,
    sourceFile,
    appName,
  ]);
  function change(i: number, patch: Partial<Step>) {
    setSteps((all) => all.map((s, n) => (n === i ? { ...s, ...patch } : s)));
    setPreview(null);
    setRegression(null);
  }
  async function perform(fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      qc.invalidateQueries();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function importOne() {
    const result = await api("/operator/http/import", "POST", {
      text: importText,
    });
    const prefix = "S" + (steps.length + 1) + "_";
    let encoded = JSON.stringify(result.step);
    const secrets = result.secrets.map((s: any) => {
      encoded = encoded.replaceAll(
        "{{" + s.name + "}}",
        "{{" + prefix + s.name + "}}",
      );
      encoded = encoded.replaceAll(
        "{{" + s.name + "|url}}",
        "{{" + prefix + s.name + "|url}}",
      );
      return {
        ...s,
        name: prefix + s.name,
        reference:
          "flow-" +
          Date.now().toString(36) +
          "-" +
          (prefix + s.name).toLowerCase().slice(0, 45),
      };
    });
    setSuggested((old) => [...old, ...secrets]);
    setSteps((old) =>
      old.length === 1 &&
      old[0].path === "/" &&
      !old[0].body &&
      !Object.keys(old[0].headers).length
        ? [JSON.parse(encoded)]
        : [...old.map((s) => ({ ...s, emit: false })), JSON.parse(encoded)],
    );
    setImportText("");
    setPreview(null);
    setRegression(null);
    toastGlobal(
      "Запит імпортовано без виконання" +
        (result.host ? ": " + result.host : ""),
    );
  }
  function regressionBody() {
    return {
      flow: flow(),
      normal_steps: normalSteps.split(",").map(Number),
      attack_steps: attackSteps.split(",").map(Number),
      normal: [{ step: normalSteps.split(",").length, contains: marker }],
      attack: [
        {
          step: attackSteps.split(",").length,
          absent_pattern: forbidden || cfg?.flag_pattern || "",
        },
      ],
      service_file: sourceFile,
      app_name: appName,
      normal_statuses: steps[+normalSteps.split(",").at(-1)! - 1]?.statuses || [
        200,
      ],
      attack_statuses: attackStatuses.split(",").map(Number),
    };
  }
  return (
    <Section label="HTTP КОНСТРУКТОР · ЗАПИТ → СЦЕНАРІЙ → ТЕСТ">
      <div className="form operator-tools">
        <div className="setup-grid">
          <label>
            Оголошена HTTP ціль
            <select
              aria-label="HTTP flow target"
              value={targetId}
              onChange={(e) => {
                setTargetId(e.target.value);
                setPreview(null);
              }}
            >
              <option value="">Оберіть ціль</option>
              {targets
                .filter((t) => t.body.protocol !== "tcp")
                .map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.body.team} / {t.body.service} / {t.body.host}:
                    {t.body.port}
                  </option>
                ))}
            </select>
          </label>
          <label>
            Назва сценарію
            <input
              aria-label="HTTP flow name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
        </div>
        <details open>
          <summary>Імпортувати успішний cURL або raw HTTP request</summary>
          <textarea
            aria-label="HTTP request import"
            className="mono"
            rows={4}
            value={importText}
            onChange={(e) => setImportText(e.target.value)}
            placeholder="curl 'http://game-host/path'"
          />
          <Button
            disabled={!importText || busy || steps.length >= 12}
            onClick={() => perform(importOne)}
          >
            Розібрати запит без виконання
          </Button>
        </details>
        {!!suggested.length && (
          <div className="operator-issue">
            <strong>
              Імпортовані секрети: зберегти у vault перед створенням
            </strong>
            {suggested.map((s) => (
              <div className="operator-row" key={s.name}>
                <code>{s.name}</code>
                <input
                  type="password"
                  readOnly
                  value={s.value}
                  aria-label={"Imported secret " + s.name}
                />
                <code>{s.reference}</code>
              </div>
            ))}
            <Button
              disabled={busy}
              onClick={() =>
                perform(async () => {
                  const next = { ...bindings };
                  for (const secret of suggested) {
                    await api("/secrets", "POST", {
                      name: secret.reference,
                      value: secret.value,
                    });
                    next[secret.name] = secret.reference;
                  }
                  setBindings(next);
                  setSuggested([]);
                  toastGlobal("Секрети збережено; у сценарії лише посилання");
                })
              }
            >
              Зберегти імпортовані секрети у vault
            </Button>
          </div>
        )}
        {steps.map((step, i) => (
          <details className="flow-step" open key={i}>
            <summary>
              Крок {i + 1} · {step.method} {step.path}
            </summary>
            <div className="setup-grid">
              <label>
                Назва
                <input
                  aria-label={`HTTP step name ${i + 1}`}
                  value={step.name}
                  onChange={(e) => change(i, { name: e.target.value })}
                />
              </label>
              <label>
                Метод
                <select
                  aria-label={`HTTP step method ${i + 1}`}
                  value={step.method}
                  onChange={(e) => change(i, { method: e.target.value })}
                >
                  <option>GET</option>
                  <option>POST</option>
                </select>
              </label>
              <label>
                Шлях із query
                <input
                  aria-label={`HTTP step path ${i + 1}`}
                  value={step.path}
                  onChange={(e) => change(i, { path: e.target.value })}
                />
              </label>
              <label>
                Очікувані statuses через кому
                <input
                  aria-label={`HTTP step statuses ${i + 1}`}
                  value={step.statuses.join(",")}
                  onChange={(e) =>
                    change(i, {
                      statuses: e.target.value.split(",").map(Number),
                    })
                  }
                />
              </label>
            </div>
            <Pairs
              label={`Headers кроку ${i + 1}`}
              value={step.headers}
              onChange={(headers) => change(i, { headers })}
            />
            <label>
              Body
              <select
                aria-label={`HTTP body type ${i + 1}`}
                value={step.body_kind}
                onChange={(e) => change(i, { body_kind: e.target.value })}
              >
                <option value="none">Без body</option>
                <option value="json">JSON</option>
                <option value="text">Текст / form-urlencoded</option>
              </select>
            </label>
            {step.body_kind !== "none" && (
              <textarea
                aria-label={`HTTP body ${i + 1}`}
                className="mono"
                rows={3}
                value={step.body}
                onChange={(e) => change(i, { body: e.target.value })}
              />
            )}
            {step.captures.map((capture, n) => (
              <div className="operator-row" key={n}>
                <input
                  aria-label={`Capture name ${i + 1}-${n + 1}`}
                  value={capture.name}
                  placeholder="NAME"
                  onChange={(e) =>
                    change(i, {
                      captures: step.captures.map((c, k) =>
                        k === n ? { ...c, name: e.target.value } : c,
                      ),
                    })
                  }
                />
                <select
                  aria-label={`Capture source ${i + 1}-${n + 1}`}
                  value={capture.source}
                  onChange={(e) =>
                    change(i, {
                      captures: step.captures.map((c, k) =>
                        k === n ? { ...c, source: e.target.value } : c,
                      ),
                    })
                  }
                >
                  <option value="json">JSON</option>
                  <option value="header">Header</option>
                  <option value="cookie">Cookie</option>
                </select>
                <input
                  aria-label={`Capture path ${i + 1}-${n + 1}`}
                  value={capture.path}
                  placeholder="data.id"
                  onChange={(e) =>
                    change(i, {
                      captures: step.captures.map((c, k) =>
                        k === n ? { ...c, path: e.target.value } : c,
                      ),
                    })
                  }
                />
                <Button
                  onClick={() =>
                    change(i, {
                      captures: step.captures.filter((_, k) => k !== n),
                    })
                  }
                >
                  <Trash2 size={13} />
                </Button>
              </div>
            ))}
            <div className="toolbar">
              <Button
                disabled={step.captures.length >= 10}
                onClick={() =>
                  change(i, {
                    captures: [
                      ...step.captures,
                      { name: "VALUE_" + (i + 1), source: "json", path: "" },
                    ],
                  })
                }
              >
                Захопити змінну з відповіді
              </Button>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={step.emit}
                  onChange={(e) => change(i, { emit: e.target.checked })}
                />{" "}
                Друкувати відповідь для parser-а
              </label>
              <Button
                disabled={steps.length <= 1}
                onClick={() => {
                  setSteps(steps.filter((_, n) => n !== i));
                  setPreview(null);
                }}
              >
                Видалити крок
              </Button>
            </div>
            {step.emit && (
              <label>
                Друкувати JSON-поле (порожнє — повна відповідь)
                <input
                  aria-label={`HTTP emit field ${i + 1}`}
                  value={step.emit_field}
                  onChange={(e) => change(i, { emit_field: e.target.value })}
                />
              </label>
            )}
          </details>
        ))}
        <Button
          disabled={steps.length >= 12}
          onClick={() => {
            setSteps([...steps.map((s) => ({ ...s, emit: false })), newStep()]);
            setPreview(null);
          }}
        >
          <Plus size={13} /> Додати HTTP крок
        </Button>
        <details>
          <summary>Змінні та посилання на vault</summary>
          <Pairs
            value={variables}
            onChange={(v) => {
              setVariables(v);
              setPreview(null);
            }}
            label="Змінні"
          />
          <Pairs
            value={bindings}
            onChange={(v) => {
              setBindings(v);
              setPreview(null);
            }}
            label="ENV → vault name"
          />
          <p className="setup-help">
            Використовуй {"{{NAME}}"} або {"{{NAME|url}}"}. Cookie із Set-Cookie
            передаються автоматично між кроками одного запуску.
          </p>
        </details>
        <div className="toolbar">
          <Button
            disabled={!targetId || busy || !!suggested.length}
            onClick={() =>
              perform(async () =>
                setPreview(await api("/operator/http/preview", "POST", flow())),
              )
            }
          >
            <Search size={13} /> Переглянути сценарій
          </Button>
          <Button
            kind="primary"
            disabled={!targetId || busy || !!suggested.length || !preview}
            onClick={() =>
              perform(async () => {
                const doc = await api<Doc>(
                  "/operator/http/projects",
                  "POST",
                  flow(),
                );
                onCreated ? onCreated(doc) : openProject(doc);
                toastGlobal(
                  "Сценарій створено. Перевір код і запусти з Scoped network",
                );
              })
            }
          >
            <FileCode size={13} /> Створити й відкрити проєкт
          </Button>
        </div>
        {preview && (
          <pre className="output-box" data-testid="http-flow-preview">
            {preview.body.files["main.py"]}
          </pre>
        )}
        <details>
          <summary>Зробити regression test із цих запитів</summary>
          <p className="setup-help">
            Окремо обери normal та attack послідовності. Номери через кому;
            логін можна включити в обидві. Перед патчем захисний тест може
            падати; після патча normal і attack мають пройти.
          </p>
          <div className="setup-grid">
            <label>
              Normal кроки
              <input
                aria-label="Regression normal steps"
                value={normalSteps}
                onChange={(e) => setNormalSteps(e.target.value)}
              />
            </label>
            <label>
              Attack кроки
              <input
                aria-label="Regression attack steps"
                value={attackSteps}
                onChange={(e) => setAttackSteps(e.target.value)}
              />
            </label>
            <label>
              Normal: стабільний marker відповіді
              <input
                aria-label="Regression normal marker"
                value={marker}
                onChange={(e) => setMarker(e.target.value)}
              />
            </label>
            <label>
              Attack: regex, якого не має бути після патча
              <input
                aria-label="Regression absent pattern"
                value={forbidden}
                placeholder={cfg?.flag_pattern || "Regex захищеного значення"}
                onChange={(e) => setForbidden(e.target.value)}
              />
            </label>
            <label>
              Attack: очікувані statuses
              <input
                aria-label="Regression attack statuses"
                value={attackStatuses}
                onChange={(e) => setAttackStatuses(e.target.value)}
              />
            </label>
            <label>
              Python WSGI source filename
              <input
                aria-label="Regression source file"
                value={sourceFile}
                onChange={(e) => setSourceFile(e.target.value)}
              />
            </label>
            <label>
              WSGI app name
              <input
                value={appName}
                onChange={(e) => setAppName(e.target.value)}
              />
            </label>
          </div>
          <div className="toolbar">
            <Button
              disabled={!targetId || !marker || busy}
              onClick={() =>
                perform(async () =>
                  setRegression(
                    await api(
                      "/operator/regression/preview",
                      "POST",
                      regressionBody(),
                    ),
                  ),
                )
              }
            >
              Згенерувати тест normal/attack
            </Button>
            <Button
              disabled={!regression || busy}
              onClick={() =>
                perform(async () => {
                  const result = await api(
                    "/operator/regression/projects",
                    "POST",
                    regressionBody(),
                  );
                  onCreated
                    ? onCreated(result.document)
                    : openProject(result.document);
                })
              }
            >
              Створити scoped HTTP test project
            </Button>
            <Button
              disabled={!regression || busy}
              onClick={() =>
                sendPatch({
                  test_code: regression.test_code,
                  test_secrets: bindings,
                })
              }
            >
              Передати WSGI test у Patch Manager
            </Button>
          </div>
          {regression && (
            <>
              <p>{regression.requirements}</p>
              <pre className="output-box">{regression.test_code}</pre>
            </>
          )}
          <ContextHelp topic="regression" />
        </details>
        {error && (
          <p role="alert" className="grep-error">
            {error}
          </p>
        )}
        <ContextHelp topic="http" />
      </div>
    </Section>
  );
}

export function ServicePassport() {
  const { data: ownServices = [] } = useDocs("services");
  const [ownService, setOwnService] = useState("");
  const [name, setName] = useState("service.py"),
    [source, setSource] = useState(""),
    [report, setReport] = useState<any>(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function inspect(fn: () => Promise<any>) {
    setBusy(true);
    setError("");
    setReport(null);
    try {
      setReport(await fn());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Section label="ПАСПОРТ СЕРВІСУ · SOURCE БЕЗ ВИКОНАННЯ">
      <div className="form">
        <details>
          <summary>Прочитати source вже налаштованого власного сервісу</summary>
          <div className="setup-grid">
            <label>
              Власний сервіс
              <select
                aria-label="Passport own service"
                value={ownService}
                onChange={(e) => setOwnService(e.target.value)}
              >
                <option value="">Оберіть сервіс</option>
                {ownServices.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Шлях відносно source_root
              <input
                aria-label="Passport own source path"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
          </div>
          <Button
            disabled={!ownService || !name || busy}
            onClick={() =>
              inspect(async () => {
                const result = await api(
                  `/services/${ownService}/source`,
                  "POST",
                  { path: name },
                );
                setSource(result.content);
                const data = await api("/operator/passport", "POST", {
                  files: { [name]: result.content },
                });
                return { ...data, source_files: { [name]: result.content } };
              })
            }
          >
            Прочитати source й побудувати паспорт
          </Button>
        </details>
        <label>
          Виданий ZIP/tar або текстовий файл
          <input
            aria-label="Service source upload"
            type="file"
            accept=".zip,.tar,.gz,.tgz,.py,.js,.ts,.go,.php,.json,.yaml,.yml,.txt"
            disabled={busy}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              inspect(async () => {
                if (file.size > 2097152) throw Error("До 2 MiB");
                const body = new FormData();
                body.append("file", file);
                const result = await fetch("/api/operator/passport/upload", {
                  method: "POST",
                  headers: { "X-Center-Request": "1" },
                  body,
                });
                const data = await result.json();
                if (!result.ok)
                  throw Error(
                    typeof data.detail === "string"
                      ? data.detail
                      : "Source import failed",
                  );
                return data;
              });
              e.target.value = "";
            }}
          />
        </label>
        <details>
          <summary>Або вставити source-файл</summary>
          <label>
            Ім'я файлу
            <input
              aria-label="Passport filename"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <textarea
            aria-label="Passport source"
            rows={7}
            className="mono"
            value={source}
            onChange={(e) => setSource(e.target.value)}
          />
          <Button
            disabled={!source || busy}
            onClick={() =>
              inspect(() =>
                api("/operator/passport", "POST", {
                  files: { [name]: source },
                }),
              )
            }
          >
            Побудувати паспорт
          </Button>
        </details>
        {error && (
          <p role="alert" className="grep-error">
            {error}
          </p>
        )}
        {report && (
          <div data-testid="service-passport">
            <div className="metric-chips">
              {report.languages.map((v: string) => (
                <Badge key={v}>{v}</Badge>
              ))}
              {report.ports.map((v: number) => (
                <Badge key={v}>port {v}</Badge>
              ))}
            </div>
            <p>
              Залежності: {report.dependencies.join(", ") || "Не визначено"}
            </p>
            {report.startup.map((r: any, i: number) => (
              <p key={i} className="mono">
                {r.file}: {r.command}
              </p>
            ))}
            <table>
              <thead>
                <tr>
                  <th>Маршрут</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {report.routes.map((r: any, i: number) => (
                  <tr key={i}>
                    <td>{r.path}</td>
                    <td>
                      {r.file}:{r.line}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {report.findings.map((f: any, i: number) => (
              <div key={i} className="operator-issue">
                <Badge tone="amber">{f.status}</Badge>
                <strong>
                  {f.file}:{f.line}
                </strong>
                <p>{f.detail}</p>
                {f.recipe_id && (
                  <Button
                    onClick={() => {
                      sendRecipe({
                        recipe_id: f.recipe_id,
                        line: f.line,
                        path: f.file,
                        source:
                          report.source_files?.[f.file] ||
                          (f.file === name ? source : ""),
                      });
                    }}
                  >
                    Відкрити рецепт патча
                  </Button>
                )}
              </div>
            ))}
            <details>
              <summary>Файли ({report.files.length})</summary>
              {report.files.map((f: any) => (
                <p key={f.name}>
                  {f.name} · {f.bytes} bytes
                </p>
              ))}
            </details>
            <p className="setup-help">
              Позначки — гіпотези для перевірки. Source та файли автоматично не
              зберігаються; мережевих запитів до цілей немає.
            </p>
          </div>
        )}
        <ContextHelp topic="passport" />
      </div>
    </Section>
  );
}

export function PatchWizard({ onDraft }: { onDraft: (value: any) => void }) {
  const { data: recipes = [] } = useQuery<any[]>({
    queryKey: ["patch-recipes"],
    queryFn: () => api("/operator/patch-recipes"),
  });
  const { data: services = [] } = useDocs("services");
  const [recipe, setRecipe] = useState("python-sqlite"),
    [path, setPath] = useState("service.py"),
    [source, setSource] = useState(""),
    [line, setLine] = useState(0),
    [owner, setOwner] = useState('record["owner_id"]'),
    [actor, setActor] = useState('session["user_id"]'),
    [service, setService] = useState(""),
    [preview, setPreview] = useState<any>(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  useEffect(() => {
    const handler = () => {
      const value = takeRecipe();
      if (!value) return;
      setRecipe(value.recipe_id);
      setLine(value.line || 0);
      setPath(value.path || "service.py");
      if (value.source) setSource(value.source);
      setPreview(null);
    };
    handler();
    window.addEventListener("adcc:recipe-select", handler);
    return () => window.removeEventListener("adcc:recipe-select", handler);
  }, []);
  async function prepare() {
    setBusy(true);
    setError("");
    try {
      setPreview(
        await api("/operator/patch-recipes/preview", "POST", {
          recipe_id: recipe,
          path,
          source,
          line,
          owner,
          actor,
        }),
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Section label="МАЙСТЕР ПАТЧА · ПІДГОТОВЛЕНИЙ РЕЦЕПТ">
      <div className="form">
        <div className="setup-grid">
          <label>
            Рецепт
            <select
              aria-label="Patch recipe"
              value={recipe}
              onChange={(e) => {
                setRecipe(e.target.value);
                setPreview(null);
              }}
            >
              {recipes.map((r) => (
                <option value={r.id} key={r.id}>
                  {r.title}
                </option>
              ))}
            </select>
          </label>
          <label>
            Власний сервіс
            <select
              aria-label="Recipe own service"
              value={service}
              onChange={(e) => setService(e.target.value)}
            >
              <option value="">Оберіть для читання source</option>
              {services.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Source path
            <input
              aria-label="Recipe source path"
              value={path}
              onChange={(e) => {
                setPath(e.target.value);
                setPreview(null);
              }}
            />
          </label>
          <label>
            Рядок (0 — знайти підтримувану конструкцію)
            <input
              aria-label="Recipe source line"
              type="number"
              min={0}
              value={line}
              onChange={(e) => {
                setLine(+e.target.value);
                setPreview(null);
              }}
            />
          </label>
        </div>
        <p>{recipes.find((r) => r.id === recipe)?.description}</p>
        <Button
          disabled={!service || busy}
          onClick={() =>
            action(async () => {
              const result = await api(`/services/${service}/source`, "POST", {
                path,
              });
              setSource(result.content);
              setPreview(null);
            }, "Source прочитано")
          }
        >
          Прочитати source власного сервісу
        </Button>
        <textarea
          aria-label="Recipe original source"
          rows={8}
          className="mono"
          spellCheck={false}
          value={source}
          onChange={(e) => {
            setSource(e.target.value);
            setPreview(null);
          }}
        />
        {recipe === "python-flask-owner" && (
          <div className="setup-grid">
            <label>
              Поле власника ресурсу
              <input
                aria-label="Recipe owner expression"
                value={owner}
                onChange={(e) => {
                  setOwner(e.target.value);
                  setPreview(null);
                }}
              />
            </label>
            <label>
              Поточний користувач
              <input
                aria-label="Recipe actor expression"
                value={actor}
                onChange={(e) => {
                  setActor(e.target.value);
                  setPreview(null);
                }}
              />
            </label>
          </div>
        )}
        <Button kind="primary" disabled={!source || busy} onClick={prepare}>
          <Shield size={13} /> Підготувати diff без застосування
        </Button>
        {preview?.requires_line &&
          preview.candidates.map((c: any) => (
            <Button
              key={c.line}
              onClick={() => {
                setLine(c.line);
                setPreview(null);
              }}
            >
              Рядок {c.line}: {c.preview}
            </Button>
          ))}
        {preview && !preview.requires_line && (
          <>
            <pre className="output-box" data-testid="recipe-diff">
              {preview.diff}
            </pre>
            <Button
              onClick={() => {
                onDraft({
                  name: recipes.find((r) => r.id === recipe)?.title || recipe,
                  service_id: +service || undefined,
                  path,
                  language: "python",
                  original: source,
                  modified: preview.modified,
                  test_code: "",
                });
                toastGlobal(
                  "Diff перенесено в Patch Manager. Додай regression test перед Apply",
                );
              }}
            >
              Передати diff у форму патча
            </Button>
          </>
        )}
        {error && (
          <p role="alert" className="grep-error">
            {error}
          </p>
        )}
        <ContextHelp topic="patch" />
      </div>
    </Section>
  );
}
