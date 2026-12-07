import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, Download, LockKeyhole, Play, Save, Shield } from "lucide-react";
import { api } from "./api";
import { SubmissionSetup } from "./SubmissionSetup";
import { NetworkDiscovery } from "./NetworkDiscovery";
import { action, Badge, Button, Section, toastGlobal } from "./ui";

const lines = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((v) => v.trim())
    .filter(Boolean);

export function GameDaySetup() {
  const [advanced, setAdvanced] = useState(false);
  return (
    <>
      <SubmissionSetup />
      <details onToggle={(event) => setAdvanced(event.currentTarget.open)}>
        <summary>Додаткові налаштування API</summary>
        {advanced && <AdvancedGameDaySetup />}
      </details>
    </>
  );
}

function AdvancedGameDaySetup() {
  const { data: report } = useQuery<any>({
    queryKey: ["competition-readiness"],
    queryFn: () => api("/competition/readiness"),
    refetchInterval: 1500,
  });
  const [roundURL, setRoundURL] = useState(""),
    [submitURL, setSubmitURL] = useState(""),
    [cidrs, setCIDRs] = useState(""),
    [origins, setOrigins] = useState(""),
    [apiCIDRs, setAPICIDRs] = useState(""),
    [protectedCIDRs, setProtectedCIDRs] = useState(""),
    [tcp, setTCP] = useState("[]"),
    [gameServices, setGameServices] = useState("[]"),
    [pattern, setPattern] = useState(""),
    [roundFields, setRoundFields] = useState("{}"),
    [roundPath, setRoundPath] = useState(""),
    [resultPath, setResultPath] = useState(""),
    [accepted, setAccepted] = useState(""),
    [rejected, setRejected] = useState(""),
    [unit, setUnit] = useState("seconds"),
    [token, setToken] = useState(""),
    [preview, setPreview] = useState("");
  const { data: saved } = useQuery<any>({
    queryKey: ["settings"],
    queryFn: () => api("/settings"),
  });
  const loaded = useRef(false);
  useEffect(() => {
    if (!saved || loaded.current) return;
    loaded.current = true;
    const epURL = (e: any) =>
      e
        ? (e.origin || saved.base_url) + e.path + (e.query ? "?" + e.query : "")
        : "";
    setRoundURL(epURL(saved.endpoints.round));
    setSubmitURL(epURL(saved.endpoints.submit));
    setCIDRs(saved.allowed_cidrs.join("\n"));
    setOrigins(saved.allowed_origins.join("\n"));
    setAPICIDRs(saved.official_cidrs.join("\n"));
    setProtectedCIDRs(saved.protected_cidrs.join("\n"));
    setGameServices(JSON.stringify(saved.game_services));
    setTCP(JSON.stringify(saved.allowed_tcp));
    setPattern(saved.flag_pattern);
    setRoundFields(JSON.stringify(saved.endpoints.round?.field_map || {}));
    setRoundPath(saved.endpoints.round?.result_path || "");
    setResultPath(saved.endpoints.submit?.result_path || "");
    setAccepted((saved.endpoints.submit?.accepted || []).join("\n"));
    setRejected((saved.endpoints.submit?.rejected || []).join("\n"));
    setUnit(saved.api_timestamp_unit);
  }, [saved]);
  const serviceRows: any[] = JSON.parse(gameServices);
  const mapping: Record<string, string> = JSON.parse(roundFields);
  const file = useRef<HTMLInputElement>(null);
  async function readPrefix(source: File) {
    if (source.size > 32768) throw new Error("Файл ключа перевищує 32 KiB");
    const first = new Uint8Array(await source.slice(0, 64).arrayBuffer());
    const prefix = String.fromCharCode(...first);
    // Never normalize, upload or persist the full key. This extraction stays in the browser.
    if (prefix.length !== 64 || /[^\x21-\x7e]/.test(prefix)) {
      setToken("");
      throw new Error(
        "Буквальні перші 64 символи містять пробіл або перенос рядка. Уточніть правило токена в організатора. Заголовок PEM і переноси не видалялися; ключ не надсилався.",
      );
    }
    setToken(prefix);
    toastGlobal(
      "Виділено 64 символи. Натисни «Зберегти тільки токен у vault».",
    );
  }
  return (
    <Section
      label="GAME-DAY SETUP / NO AI REQUIRED"
      aside={
        <Badge tone={report?.queue_ready ? "green" : "amber"}>
          {report?.queue_ready ? "READY TO ACTIVATE" : "CONFIGURATION REQUIRED"}
        </Badge>
      }
    >
      <div className="operations-note game-note">
        <LockKeyhole size={17} />
        <div>
          <strong>Підготовлені автоматизації працюють без LLM</strong>
          <span>
            Токен зберігається зашифрованим. Мережеві запити йдуть до
            налаштованого API та ігрових цілей.
          </span>
        </div>
      </div>
      <div className="form">
        <details open>
          <summary>
            1 / Токен організаторів — без передавання повного SSH-ключа
          </summary>
          <div className="setup-grid">
            <label>
              Токен: рівно 64 символи
              <input
                type="password"
                autoComplete="off"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                maxLength={64}
              />
            </label>
            <div className="field-actions">
              <Button onClick={() => file.current?.click()}>
                <Download size={14} />
                Виділити 64 символи з локального файлу
              </Button>
              <input
                ref={file}
                type="file"
                hidden
                onChange={(e) => {
                  const source = e.target.files?.[0];
                  if (source) action(() => readPrefix(source));
                  e.target.value = "";
                }}
              />
            </div>
          </div>
          <p className="setup-help">
            PEM/OpenSSH-префікс часто містить перенос рядка, несумісний з
            Bearer-заголовком. Не видаляємо заголовок чи переноси за
            припущенням. У такому разі уточніть точний формат у техпідтримки.
          </p>
          <Button
            disabled={token.length !== 64 || /[^\x21-\x7e]/.test(token)}
            onClick={() =>
              action(async () => {
                await api("/competition/token", "POST", {
                  name: "organizer-api",
                  value: token,
                });
                setToken("");
              }, "Organizer token encrypted and stored")
            }
          >
            <Save size={14} />
            Зберегти тільки токен у vault
          </Button>
        </details>
        <details open>
          <summary>2 / Виданий scope та документовані URL</summary>
          <div className="setup-grid">
            <label>
              Повний GET URL інформації про раунд
              <input
                value={roundURL}
                onChange={(e) => setRoundURL(e.target.value)}
                placeholder="Вставте URL, оголошений на старті"
              />
            </label>
            <label>
              Повний POST URL здачі флагів
              <input
                value={submitURL}
                onChange={(e) => setSubmitURL(e.target.value)}
                placeholder="Вставте URL, оголошений на старті"
              />
            </label>
          </div>
          <NetworkDiscovery
            officialURLs={[roundURL, submitURL]}
            excludeCIDRs={[...lines(apiCIDRs), ...lines(protectedCIDRs)]}
            onApplied={(config) => {
              setCIDRs(config.allowed_cidrs.join("\n"));
              setOrigins(config.allowed_origins.join("\n"));
              setGameServices(JSON.stringify(config.game_services));
              setTCP(JSON.stringify(config.allowed_tcp));
              setAPICIDRs(config.official_cidrs.join("\n"));
              setProtectedCIDRs(config.protected_cidrs.join("\n"));
            }}
          />
          <details className="options network-manual">
            <summary>Ручне налаштування мережі</summary>
            <div className="setup-grid">
              <label>
                IP/CIDR лише офіційного API
                <textarea
                  rows={3}
                  value={apiCIDRs}
                  onChange={(e) => setAPICIDRs(e.target.value)}
                />
              </label>
              <label>
                Захищені підмережі організаторів
                <textarea
                  rows={3}
                  value={protectedCIDRs}
                  onChange={(e) => setProtectedCIDRs(e.target.value)}
                />
              </label>
              <label>
                Ігрові CIDR — по одному на рядок
                <textarea
                  rows={3}
                  value={cidrs}
                  onChange={(e) => setCIDRs(e.target.value)}
                />
              </label>
              <label>
                Дозволені origins ігрових HTTP-сервісів
                <textarea
                  rows={3}
                  value={origins}
                  onChange={(e) => setOrigins(e.target.value)}
                  placeholder="scheme://IP:port — без path"
                />
              </label>
              <div className="service-rules">
                <p>Ігрові сервіси: назва, протокол і публічний порт</p>
                {serviceRows.map((rule, index) => (
                  <div className="service-rule" key={index}>
                    <input
                      aria-label={"Game service name " + (index + 1)}
                      placeholder="Назва змагання"
                      value={rule.name}
                      onChange={(e) =>
                        setGameServices(
                          JSON.stringify(
                            serviceRows.map((v, i) =>
                              i === index ? { ...v, name: e.target.value } : v,
                            ),
                          ),
                        )
                      }
                    />
                    <select
                      aria-label={"Game service protocol " + (index + 1)}
                      value={rule.protocol}
                      onChange={(e) =>
                        setGameServices(
                          JSON.stringify(
                            serviceRows.map((v, i) =>
                              i === index
                                ? { ...v, protocol: e.target.value }
                                : v,
                            ),
                          ),
                        )
                      }
                    >
                      <option value="http">HTTP</option>
                      <option value="https">HTTPS</option>
                      <option value="tcp">TCP</option>
                    </select>
                    <input
                      aria-label={"Game service port " + (index + 1)}
                      type="number"
                      min={1}
                      max={65535}
                      value={rule.port}
                      onChange={(e) =>
                        setGameServices(
                          JSON.stringify(
                            serviceRows.map((v, i) =>
                              i === index ? { ...v, port: +e.target.value } : v,
                            ),
                          ),
                        )
                      }
                    />
                    <Button
                      onClick={() =>
                        setGameServices(
                          JSON.stringify(
                            serviceRows.filter((_, i) => i !== index),
                          ),
                        )
                      }
                    >
                      ×
                    </Button>
                  </div>
                ))}
                <Button
                  onClick={() =>
                    setGameServices(
                      JSON.stringify([
                        ...serviceRows,
                        { name: "", protocol: "http", port: 80 },
                      ]),
                    )
                  }
                >
                  + Додати сервіс
                </Button>
              </div>
              <label>
                Дозволені TCP endpoints, JSON
                <textarea
                  rows={4}
                  value={tcp}
                  onChange={(e) => setTCP(e.target.value)}
                />
              </label>
            </div>
          </details>
          <div className="setup-grid">
            <label>
              Справжній regex флага
              <input
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                placeholder="Формат, виданий організаторами"
              />
            </label>
          </div>
          <Button
            disabled={!roundURL || !submitURL}
            onClick={() =>
              action(async () => {
                const r = await api("/competition/resolve-api", "POST", {
                  urls: [roundURL, submitURL],
                });
                setAPICIDRs(r.cidrs.join("\n"));
              }, "IP API визначено")
            }
          >
            <Shield size={14} />
            Визначити IP API
          </Button>
        </details>
        <details open>
          <summary>
            3 / Відповіді API — налаштовується за фактичним JSON
          </summary>
          <div className="setup-grid">
            <label>
              Result path об'єкта раунду
              <input
                value={roundPath}
                onChange={(e) => setRoundPath(e.target.value)}
                placeholder="Порожньо = весь JSON"
              />
            </label>
            <label>
              Одиниці часу API
              <select value={unit} onChange={(e) => setUnit(e.target.value)}>
                <option value="seconds">Unix seconds</option>
                <option value="milliseconds">Unix milliseconds</option>
                <option value="iso8601">ISO 8601 with timezone</option>
              </select>
            </label>
            <div>
              <p>
                Поля раунду: введіть шлях до відповідного поля з фактичного JSON
              </p>
              {[
                ["round", "Номер раунду"],
                ["server_time", "Поточний час сервера"],
                ["starts_at", "Початок раунду"],
                ["ends_at", "Кінець раунду"],
                ["remaining_seconds", "Або секунд до кінця раунду"],
              ].map(([key, label]) => (
                <label key={key}>
                  {label}
                  <input
                    aria-label={"Round mapping " + key}
                    value={mapping[key] || ""}
                    placeholder="Шлях поля, без припущень"
                    onChange={(e) => {
                      const next = { ...mapping };
                      if (e.target.value) next[key] = e.target.value;
                      else delete next[key];
                      setRoundFields(JSON.stringify(next));
                    }}
                  />
                </label>
              ))}
            </div>
            <div className="setup-help">
              Зіставте round, server_time та starts_at/ends_at або
              remaining_seconds з реальними JSON-шляхами. Назви полів
              організаторів не припускаються. Спершу можна зберегти порожній
              mapping і виконати GET для перегляду відповіді.
            </div>
            <label>
              Шлях до результату здачі
              <input
                value={resultPath}
                onChange={(e) => setResultPath(e.target.value)}
                placeholder="Шлях до verdict/status у реальній відповіді"
              />
            </label>
            <label>
              Значення Accepted — по одному на рядок
              <textarea
                rows={2}
                value={accepted}
                onChange={(e) => setAccepted(e.target.value)}
              />
            </label>
            <label>
              Значення Rejected — по одному на рядок
              <textarea
                rows={2}
                value={rejected}
                onChange={(e) => setRejected(e.target.value)}
              />
            </label>
          </div>
        </details>
        <div className="toolbar">
          <Button
            kind="primary"
            disabled={!roundURL || !submitURL}
            onClick={() =>
              action(
                () =>
                  api("/competition/configure", "POST", {
                    round_url: roundURL,
                    submit_url: submitURL,
                    official_cidrs: lines(apiCIDRs),
                    game_cidrs: lines(cidrs),
                    game_origins: lines(origins),
                    game_tcp: JSON.parse(tcp),
                    game_services: JSON.parse(gameServices),
                    protected_cidrs: lines(protectedCIDRs),
                    flag_pattern: pattern,
                    round_result_path: roundPath,
                    round_fields: JSON.parse(roundFields),
                    submission_result_path: resultPath,
                    accepted: accepted.split("\n").filter(Boolean),
                    rejected: rejected.split("\n").filter(Boolean),
                    timestamp_unit: unit,
                  }),
                "Live configuration saved; automatic requests are not enabled yet",
              )
            }
          >
            <Save size={14} />
            Зберегти live-конфігурацію
          </Button>
          <Button
            onClick={() =>
              action(async () => {
                const r = await api("/competition/probe-round", "POST");
                setPreview(
                  r.preview +
                    "\n\n" +
                    (r.clock_valid ? "Round mapping validated" : r.error),
                );
              }, "Round GET completed; inspect the actual response")
            }
          >
            <Check size={14} />
            GET раунд / перевірити mapping
          </Button>
          <Button
            kind="primary"
            disabled={!report?.queue_ready}
            onClick={() =>
              action(
                () => api("/competition/activate", "POST"),
                "Automatic flag dispatch and round sync activated",
              )
            }
          >
            <Play size={13} />
            Увімкнути автоматичний режим
          </Button>
        </div>
        {preview && <pre className="output-box">{preview}</pre>}
        <div className="readiness-grid">
          {report?.checks.map((c: any) => (
            <div key={c.id}>
              <Badge tone={c.ok ? "green" : "amber"}>
                {c.ok ? "OK" : "WAIT"}
              </Badge>
              <span>{c.label}</span>
            </div>
          ))}
        </div>
        <p className="setup-help">
          Флаги діють лише у своєму раунді. При застарілому офіційному таймері
          відправлення та мережеві дозволи нових script runs призупиняються.
          Невизначений результат POST не надсилається повторно автоматично.
        </p>
      </div>
    </Section>
  );
}
