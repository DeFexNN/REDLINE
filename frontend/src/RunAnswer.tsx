import { useState } from "react";
import { api, type Doc } from "./api";
import { action, Button } from "./ui";
import { navigate, openProject } from "./handoff";

export function RunAnswer({
  runId,
  scriptId,
  buttonLabel = "Подивитися відповідь",
}: {
  runId: number;
  scriptId?: number;
  buttonLabel?: string;
}) {
  const [answer, setAnswer] = useState<{
    output: string;
    error: string;
    status: string;
  } | null>(null);
  const [shown, setShown] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  async function load() {
    setBusy(true);
    setError("");
    setCopied(false);
    try {
      const [run, original] = await Promise.all([
        api(`/runs/${runId}`),
        api(`/grep-helper/runs/${runId}/stdout`),
      ]);
      setAnswer({
        output: original.captured ? original.output : run.output,
        error: run.error,
        status: run.status,
      });
      setShown(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const text = answer
    ? [answer.output, answer.error && `Повідомлення програми:\n${answer.error}`]
        .filter(Boolean)
        .join("\n\n")
    : "";
  return (
    <div className="run-answer">
      <Button disabled={busy} onClick={load}>
        {busy ? "Відкриваю…" : buttonLabel}
      </Button>
      {error && <p role="alert">Не вдалося відкрити відповідь: {error}</p>}
      {shown && answer && (
        <div>
          <p>
            Відповідь зі спроби №{runId}. Тут можна виділити й скопіювати текст.
          </p>
          {["Queued", "Running"].includes(answer.status) && (
            <p>
              Скрипт ще працює. Натисни «Оновити відповідь», щоб побачити новий
              текст.
            </p>
          )}
          {text ? (
            <textarea
              aria-label={`Відповідь скрипта ${runId}`}
              readOnly
              value={text}
              rows={10}
              spellCheck={false}
              style={{
                width: "100%",
                minWidth: 260,
                maxWidth: "100%",
                fontFamily: "monospace",
              }}
            />
          ) : (
            <p>Скрипт нічого не написав.</p>
          )}
          <div className="toolbar">
            <Button
              disabled={!text}
              onClick={() =>
                action(async () => {
                  await navigator.clipboard.writeText(text);
                  setCopied(true);
                })
              }
            >
              {copied ? "Скопійовано" : "Скопіювати відповідь"}
            </Button>
            <Button disabled={busy} onClick={load}>
              Оновити відповідь
            </Button>
            {scriptId && (
              <Button
                onClick={() =>
                  action(async () => {
                    const scripts = await api<Doc[]>("/documents/scripts");
                    const script = scripts.find((s) => s.id === scriptId);
                    if (!script) throw new Error("Цей скрипт уже видалено");
                    navigate(1);
                    requestAnimationFrame(() => openProject(script));
                  })
                }
              >
                Відкрити скрипт
              </Button>
            )}
            <Button
              onClick={() => {
                setShown(false);
                setAnswer(null);
                setCopied(false);
              }}
            >
              Сховати
            </Button>
          </div>
          {scriptId && (
            <p className="setup-help">
              У редакторі можна змінити скрипт і запустити знову. Перед запуском
              перевір IP у скрипті.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
