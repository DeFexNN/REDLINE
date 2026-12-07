import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { action, Badge, Button, qc } from "./ui";
import { ContextHelp } from "./OperatorTools";

export function ParserCorpus({
  pattern,
  text,
  expected,
  onPattern,
}: {
  pattern: string;
  text: string;
  expected: string;
  onPattern: (pattern: string) => void;
}) {
  const [cases, setCases] = useState<
      { name: string; text: string; expected: string[] }[]
    >([]),
    [result, setResult] = useState<any>(null),
    [name, setName] = useState("Зразки parser-а"),
    [selected, setSelected] = useState(""),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const { data: saved = [] } = useQuery<any[]>({
    queryKey: ["parser-corpora"],
    queryFn: () => api("/operator/parser/corpora"),
  });
  function change(index: number, patch: any) {
    setCases(cases.map((c, i) => (i === index ? { ...c, ...patch } : c)));
    setResult(null);
  }
  async function test() {
    setBusy(true);
    setError("");
    try {
      setResult(
        await api("/operator/parser/corpus", "POST", { pattern, cases }),
      );
    } catch (e) {
      setError((e as Error).message);
      setResult(null);
    } finally {
      setBusy(false);
    }
  }
  return (
    <details className="parser-corpus">
      <summary>Перевірити parser на корпусі зразків</summary>
      <div className="form">
        <p>
          У кожному зразку задай усі очікувані прапори, по одному на рядок.
          Повтори теж враховуються. Перевірка не передає прапори у чергу.
        </p>
        <div className="toolbar">
          <Button
            disabled={!text || cases.length >= 12}
            onClick={() => {
              setCases([
                ...cases,
                {
                  name: `Зразок ${cases.length + 1}`,
                  text,
                  expected: expected ? [expected] : [],
                },
              ]);
              setResult(null);
            }}
          >
            Додати поточний вивід у корпус
          </Button>
          <Button
            disabled={cases.length >= 12}
            onClick={() => {
              setCases([
                ...cases,
                { name: `Зразок ${cases.length + 1}`, text: "", expected: [] },
              ]);
              setResult(null);
            }}
          >
            Додати порожній зразок
          </Button>
        </div>
        {cases.map((item, i) => (
          <details open className="flow-step" key={i}>
            <summary>{item.name}</summary>
            <label>
              Назва
              <input
                aria-label={`Corpus name ${i + 1}`}
                value={item.name}
                onChange={(e) => change(i, { name: e.target.value })}
              />
            </label>
            <label>
              Вивід
              <textarea
                className="mono"
                aria-label={`Corpus output ${i + 1}`}
                rows={4}
                value={item.text}
                onChange={(e) => change(i, { text: e.target.value })}
              />
            </label>
            <label>
              Очікувані прапори, по одному на рядок
              <textarea
                aria-label={`Corpus expected ${i + 1}`}
                className="mono"
                rows={2}
                value={item.expected.join("\n")}
                onChange={(e) =>
                  change(i, {
                    expected: e.target.value.split("\n").filter(Boolean),
                  })
                }
              />
            </label>
            <Button
              onClick={() => {
                setCases(cases.filter((_, n) => n !== i));
                setResult(null);
              }}
            >
              Видалити зразок
            </Button>
          </details>
        ))}
        <Button disabled={!pattern || !cases.length || busy} onClick={test}>
          Перевірити весь корпус
        </Button>
        {result && (
          <div data-testid="corpus-result">
            <Badge tone={result.passed ? "green" : "red"}>
              {result.passed ? "Усі зразки PASS" : "Є пропуски або зайві збіги"}
            </Badge>
            {result.cases.map((item: any, i: number) => (
              <div className="operator-issue" key={i}>
                <strong>
                  {item.name}: {item.passed ? "PASS" : "FAIL"}
                </strong>
                <p>
                  Збігів: {item.count}; пропущено: {item.missing.length};
                  зайвих: {item.extra.length}
                </p>
                {!!item.missing.length && (
                  <pre className="output-box">
                    Пропущені: {item.missing.join("\n")}
                  </pre>
                )}
                {!!item.extra.length && (
                  <pre className="output-box">
                    Зайві: {item.extra.join("\n")}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
        <details>
          <summary>Зберегти або завантажити зашифрований корпус</summary>
          <label>
            Назва корпусу
            <input
              aria-label="Saved corpus name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <Button
            disabled={!pattern || !cases.length || busy}
            onClick={() =>
              action(
                () =>
                  api("/operator/parser/corpora", "POST", {
                    pattern,
                    name,
                    cases,
                  }),
                "Корпус збережено зашифрованим",
              )
            }
          >
            Зберегти корпус
          </Button>
          <select
            aria-label="Saved parser corpus"
            value={selected}
            onChange={(e) => setSelected(e.target.value)}
          >
            <option value="">Оберіть збережений корпус</option>
            {saved.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
          <div className="toolbar">
            <Button
              disabled={!selected || busy}
              onClick={() =>
                action(async () => {
                  const data = await api(
                    `/operator/parser/corpora/${selected}`,
                  );
                  setCases(data.cases);
                  setName(data.name);
                  onPattern(data.pattern);
                  setResult(null);
                }, "Корпус завантажено без сабміту")
              }
            >
              Завантажити корпус і regex
            </Button>
            <Button
              disabled={!selected || busy}
              onClick={() =>
                action(async () => {
                  await api(`/operator/parser/corpora/${selected}`, "DELETE");
                  setSelected("");
                  qc.invalidateQueries();
                }, "Корпус видалено")
              }
            >
              Видалити корпус
            </Button>
          </div>
        </details>
        {error && (
          <p role="alert" className="grep-error">
            {error}
          </p>
        )}
        <ContextHelp topic="parser" />
      </div>
    </details>
  );
}
