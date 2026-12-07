import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type Doc } from "./api";
import { Badge, Button, Section, useDocs } from "./ui";
import { PreparationPanel } from "./PreparationPanel";
import { ScriptStudio } from "./ScriptStudio";
import { PatchPanel } from "./OperatorPanels";
import { HttpBuilder, ServicePassport } from "./OperatorTools";
import { navigate } from "./handoff";

export function OperatorWorkspace(props: any) {
  const [stage, setStage] = useState("discovery"),
    [selected, setSelected] = useState<Doc | null>(null);
  const { data: readiness } = useQuery<any>({
    queryKey: ["competition-readiness"],
    queryFn: () => api("/competition/readiness"),
    refetchInterval: 3000,
  });
  const { data: scripts = [] } = useDocs("scripts");
  const stages = [
    ["discovery", "Перевірити IP"],
    ["start", "Здача флагів"],
    ["build", "Свій запит"],
    ["run", "Мої скрипти"],
    ["defense", "Наші сервіси"],
  ];
  useEffect(() => {
    const handler = (event: Event) => {
      setSelected((event as CustomEvent<Doc>).detail);
      setStage("run");
    };
    const home = () => {
      setStage("discovery");
      setSelected(null);
    };
    window.addEventListener("adcc:open-project", handler);
    window.addEventListener("adcc:scan-home", home);
    return () => {
      window.removeEventListener("adcc:open-project", handler);
      window.removeEventListener("adcc:scan-home", home);
    };
  }, []);
  const recent = selected
    ? props.data.runs.find((r: any) => r.document_id === selected.id)
    : props.data.runs[0];
  const next = (
    {
      start: readiness?.queue_ready
        ? "Готово — обери оголошену ціль і підготовлений сценарій"
        : "Додай дані організатора для здачі флагів",
      discovery:
        "Встав IP суперника й натисни «Перевірити IP». Решта з’явиться нижче.",
      build:
        "Встав робочий HTTP запит, додай capture і переглянь готовий сценарій",
      run: !recent
        ? "Вибери проєкт і перевір один запуск"
        : ["Queued", "Running"].includes(recent.status)
          ? "Процес працює — за потреби передай команду PoC"
          : recent.status === "Succeeded"
            ? "Перевір parser та Accepted; успішний запуск можна повторювати щораунду"
            : "Відкрий діагностику запуску та виправ конкретний блокер",
      defense:
        "Прочитай source, переглянь diff і перевір normal/attack перед Apply",
    } as Record<string, string>
  )[stage];
  return (
    <div className="operator-workspace">
      {stage !== "discovery" && (
        <Section label="ПОЧНИ ТУТ">
          <div className="form">
            <p className="operator-next">{next}</p>
            <div className="operator-stages">
              {stages.slice(0, 2).map(([id, label]) => (
                <Button
                  key={id}
                  kind={stage === id ? "primary" : ""}
                  onClick={() => (id === "start" ? navigate(11) : setStage(id))}
                >
                  {label}
                </Button>
              ))}
            </div>
            <details>
              <summary>Інші інструменти</summary>
              <div className="toolbar">
                {stages
                  .slice(2)
                  .filter(([id]) => id !== "run")
                  .map(([id, label]) => (
                    <Button key={id} onClick={() => setStage(id)}>
                      {label}
                    </Button>
                  ))}
              </div>
            </details>
            <div className="metric-chips">
              <Badge tone={readiness?.queue_ready ? "green" : "amber"}>
                Здача флагів:{" "}
                {readiness?.queue_ready
                  ? "Готово"
                  : "Ще не підключена — IP уже можна перевіряти"}
              </Badge>
            </div>
          </div>
        </Section>
      )}
      <div className="toolbar operator-shortcuts">
        {stage === "discovery" && (
          <Button onClick={() => navigate(11)}>Здача флагів</Button>
        )}
        <Button onClick={() => navigate(1)}>Мої скрипти</Button>
        <Button onClick={() => navigate(3)}>Знайдені флаги</Button>
        {stage === "discovery" && (
          <>
            <details className="operator-extra-tools">
              <summary>Інші інструменти</summary>
              <div className="toolbar">
                {stages
                  .slice(2)
                  .filter(([id]) => id !== "run")
                  .map(([id, label]) => (
                    <Button key={id} onClick={() => setStage(id)}>
                      {label}
                    </Button>
                  ))}
              </div>
            </details>
            <Badge tone={readiness?.queue_ready ? "green" : "amber"}>
              {readiness?.queue_ready
                ? "Здача флагів готова"
                : "Здача флагів не підключена"}
            </Badge>
          </>
        )}
      </div>
      {stage === "discovery" && (
        <>
          <PreparationPanel simple />
        </>
      )}
      {stage === "build" && (
        <HttpBuilder
          onCreated={(doc) => {
            setSelected(doc);
            setStage("run");
          }}
        />
      )}
      {stage === "run" && (
        <>
          <Section label="ОБЕРИ ПІДГОТОВЛЕНИЙ ПРОЄКТ">
            <div className="form">
              <select
                aria-label="Operator project"
                value={selected?.id || ""}
                onChange={(e) =>
                  setSelected(
                    scripts.find((s) => s.id === +e.target.value) || null,
                  )
                }
              >
                <option value="">Новий / поточний проєкт</option>
                {scripts.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
              <div className="toolbar">
                <Button onClick={() => navigate(1)}>
                  Відкрити повний Script Studio
                </Button>
                <Button onClick={() => navigate(8)}>Кампанії щораунду</Button>
                <Button onClick={() => navigate(3)}>Flag Manager</Button>
              </div>
            </div>
          </Section>
          <ScriptStudio {...props} compact initialProject={selected} />
        </>
      )}
      {stage === "defense" && (
        <>
          <ServicePassport />
          <PatchPanel />
        </>
      )}
    </div>
  );
}
