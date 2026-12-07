import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Check,
  Copy,
  ScanText,
  Save,
  Send,
  TerminalSquare,
} from "lucide-react";
import { api } from "./api";
import { Badge, Button, qc, Section, toastGlobal } from "./ui";
import { ParserCorpus } from "./ParserCorpus";
import { ContextHelp } from "./OperatorTools";

type Match = { value: string; start: number; end: number };
type Analysis = {
  matches: Match[];
  count: number;
  unique: boolean;
  selected_matched: boolean;
  truncated: boolean;
};
type Candidate = {
  label: string;
  pattern: string;
  count: number;
  unique: boolean;
};
type Generated = {
  pattern: string;
  format_pattern: string;
  candidates: Candidate[];
  analysis: Analysis;
  accepted_by_configured_format: boolean;
  configured_format: string;
  grep_command: string;
};
type Props = {
  sample: { text: string; id: number } | null;
  output: string;
  runId?: number;
  scriptName: string;
  extractor: string;
  onApply: (pattern: string) => Promise<unknown>;
};

export function GrepHelper({
  sample,
  output,
  runId,
  scriptName,
  extractor,
  onApply,
}: Props) {
  const [source, setSource] = useState("");
  const [selection, setSelection] = useState({ start: 0, end: 0 });
  const [fixed, setFixed] = useState(true);
  const [generated, setGenerated] = useState<Generated | null>(null);
  const [pattern, setPattern] = useState("");
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [command, setCommand] = useState("");
  const [second, setSecond] = useState("");
  const [secondResult, setSecondResult] = useState<Analysis | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [queuedDigest, setQueuedDigest] = useState("");
  const [queueMessage, setQueueMessage] = useState("");
  const { data: readiness } = useQuery<any>({
    queryKey: ["competition-readiness"],
    queryFn: () => api("/competition/readiness"),
    refetchInterval: 3000,
  });
  const { data: flags = [] } = useQuery<any[]>({
    queryKey: ["flags"],
    queryFn: () => api("/flags"),
    enabled: !!queuedDigest,
    refetchInterval: queuedDigest ? 1000 : false,
  });
  const receipt = flags.find((flag) => flag.digest === queuedDigest);
  const input = useRef<HTMLTextAreaElement>(null);
  const request = useRef(0);
  const selected = source.slice(selection.start, selection.end);

  function invalidate() {
    request.current++;
    setBusy(false);
    setGenerated(null);
    setAnalysis(null);
    setSecondResult(null);
    setCommand("");
    setError("");
    setQueuedDigest("");
    setQueueMessage("");
  }
  function load(text: string) {
    invalidate();
    setSource(text);
    setSelection({ start: 0, end: 0 });
    setPattern("");
  }
  useEffect(() => {
    if (sample) load(sample.text);
  }, [sample]);
  useEffect(
    () => () => {
      request.current++;
    },
    [],
  );

  async function work(fn: (id: number) => Promise<void>) {
    const id = ++request.current;
    setBusy(true);
    setError("");
    try {
      await fn(id);
    } catch (e) {
      if (id === request.current) {
        setAnalysis(null);
        setSecondResult(null);
        setCommand("");
        setError((e as Error).message);
      }
    } finally {
      if (id === request.current) setBusy(false);
    }
  }
  async function loadOutput() {
    setBusy(true);
    setError("");
    try {
      const original = runId
        ? await api<{ captured: boolean; output: string }>(
            `/grep-helper/runs/${runId}/stdout`,
          )
        : null;
      load(original?.captured ? original.output : output);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  function bounds() {
    // Textarea offsets count UTF-16 units; the Python API counts Unicode characters.
    return {
      start: Array.from(source.slice(0, selection.start)).length,
      end: Array.from(source.slice(0, selection.end)).length,
    };
  }
  async function generate() {
    await work(async (id) => {
      const result = await api<Generated>("/grep-helper/generate", "POST", {
        text: source,
        ...bounds(),
        fixed_length: fixed,
      });
      if (id !== request.current) return;
      setGenerated(result);
      setPattern(result.pattern);
      setAnalysis(result.analysis);
      setCommand(result.grep_command);
      setSecondResult(null);
    });
  }
  async function test(next = pattern) {
    setPattern(next);
    setAnalysis(null);
    setSecondResult(null);
    await work(async (id) => {
      const result = await api<Analysis & { grep_command: string }>(
        "/grep-helper/test",
        "POST",
        {
          pattern: next,
          text: source,
          ...(selected ? bounds() : {}),
        },
      );
      if (id !== request.current) return;
      setAnalysis(result);
      setCommand(result.grep_command);
      if (second) {
        const other = await api<Analysis>("/grep-helper/test", "POST", {
          pattern: next,
          text: second,
        });
        if (id === request.current) setSecondResult(other);
      }
    });
  }
  const canApply =
    !!analysis?.unique &&
    !!scriptName &&
    !busy &&
    (!second || !!secondResult?.count);
  const canQueue =
    !!analysis?.unique && !busy && (!second || !!secondResult?.count);

  async function queueFlag() {
    await work(async (id) => {
      const value = selected.trim();
      const result = await api<{
        new: number;
        duplicate: number;
        invalid: number;
      }>("/flags", "POST", {
        values: [value],
        source: "grep-helper",
      });
      if (result.invalid)
        throw Error(
          "Flag Manager відхилив формат. Перевір формат флага у Settings; прапор не надіслано.",
        );
      qc.invalidateQueries();
      if (id !== request.current) return;
      const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(value),
      );
      if (id !== request.current) return;
      setQueuedDigest(
        Array.from(new Uint8Array(digest), (byte) =>
          byte.toString(16).padStart(2, "0"),
        ).join(""),
      );
      setQueueMessage(
        result.duplicate
          ? "Цей прапор уже є у Flag Manager; повторний POST не створено."
          : "Прапор додано у Flag Manager. Статус офіційної відповіді — нижче.",
      );
      qc.invalidateQueries();
    });
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      toastGlobal("Скопійовано");
    } catch {
      setError(
        "Не вдалося скопіювати. Виділіть текст у полі й натисніть Ctrl+C.",
      );
    }
  }

  return (
    <div id="grep-helper">
      <Section
        label="GREP HELPER · ВИДІЛИ ПРАПОР → ОТРИМАЙ ПАТЕРН"
        aside={<Badge>LOCAL · NO AI</Badge>}
      >
        <div className="form grep-helper">
          <div className="toolbar">
            <Button
              disabled={!output || busy}
              onClick={() => void loadOutput()}
            >
              <TerminalSquare size={14} /> Взяти stdout{" "}
              {runId ? `#${runId}` : ""}
            </Button>
            {extractor && <Badge tone="green">Патерн скрипта збережено</Badge>}
          </div>
          <div className="grep-dispatch">
            <Badge
              tone={
                readiness?.auto_submit && readiness?.queue_ready
                  ? "green"
                  : "amber"
              }
            >
              {readiness?.auto_submit && readiness?.queue_ready
                ? "Автосабміт увімкнений · черга готова"
                : "Автосабміт очікує налаштування"}
            </Badge>
            {readiness?.queue_ready && !readiness.auto_submit && (
              <Button
                disabled={busy}
                onClick={() =>
                  work(async () => {
                    await api("/competition/activate", "POST");
                    qc.invalidateQueries();
                    toastGlobal("Автосабміт увімкнено");
                  })
                }
              >
                Увімкнути автосабміт
              </Button>
            )}
            {!readiness?.queue_ready && (
              <p className="setup-help">
                Settings → Game-day setup: офіційні URL, токен, формат, mapping
                відповіді та свіжий раунд. Надсилання почнеться після готовності
                API, раунду й увімкнення автосабміту.
              </p>
            )}
          </div>
          <label>
            1 / Встав вивід PoC або shell і виділи мишею лише прапор
            <textarea
              ref={input}
              aria-label="Grep helper output"
              className="mono grep-source"
              spellCheck={false}
              rows={8}
              value={source}
              placeholder={
                "$ cat flag.txt\nВстав сюди справжній вивід і виділи прапор"
              }
              onChange={(e) => load(e.target.value)}
              onSelect={(e) => {
                const { selectionStart: start, selectionEnd: end } =
                  e.currentTarget;
                if (start !== selection.start || end !== selection.end) {
                  invalidate();
                  setSelection({ start, end });
                }
              }}
            />
          </label>
          <div className="grep-selection">
            <span className="muted">
              Виділення · {Array.from(selected).length} символів
            </span>
            <code data-testid="grep-selected">
              {selected || "Виділи прапор у полі вище"}
            </code>
          </div>
          <div className="toolbar">
            <label className="checkbox">
              <input
                type="checkbox"
                checked={fixed}
                onChange={(e) => {
                  setFixed(e.target.checked);
                  invalidate();
                }}
              />
              Зберігати довжину прапора
            </label>
            <Button
              kind="primary"
              disabled={!selected || busy}
              onClick={generate}
            >
              <ScanText size={14} /> {busy ? "Перевіряю…" : "Побудувати патерн"}
            </Button>
          </div>
          <p className="setup-help">
            Змінна частина узагальнюється за алфавітом і довжиною. Якщо формат
            ловить зайві токени, helper додає контекст із того самого рядка.
            Унікальність перевіряється на вставленому виводі; інший формат
            потребує нової перевірки.
          </p>
          {(generated || pattern) && (
            <>
              {generated && (
                <label>
                  Варіант патерна
                  <select
                    aria-label="Grep pattern candidate"
                    value={pattern}
                    disabled={busy}
                    onChange={(e) => test(e.target.value)}
                  >
                    {!generated.candidates.some(
                      (c) => c.pattern === pattern,
                    ) && <option value={pattern}>Власний regex</option>}
                    {generated.candidates.map((c) => (
                      <option key={c.pattern} value={c.pattern}>
                        {c.label} · {c.count} збіг(ів)
                        {c.unique ? " · точний" : ""}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <label>
                2 / Regex, який повертає лише значення прапора
                <textarea
                  aria-label="Flag extraction pattern"
                  className="mono"
                  rows={3}
                  spellCheck={false}
                  value={pattern}
                  onChange={(e) => {
                    request.current++;
                    setBusy(false);
                    setPattern(e.target.value);
                    setAnalysis(null);
                    setSecondResult(null);
                    setCommand("");
                    setError("");
                  }}
                />
              </label>
              <label>
                Другий зразок виводу — перевірка після зміни прапора
                (необов'язково)
                <textarea
                  aria-label="Grep verification output"
                  className="mono"
                  rows={3}
                  value={second}
                  spellCheck={false}
                  onChange={(e) => {
                    request.current++;
                    setBusy(false);
                    setSecond(e.target.value);
                    setSecondResult(null);
                  }}
                />
              </label>
              <div className="toolbar">
                <Button disabled={!pattern || busy} onClick={() => test()}>
                  <Check size={14} /> Перевірити патерн
                </Button>
                <Button
                  disabled={!analysis || busy}
                  onClick={() => copy(pattern)}
                >
                  <Copy size={14} /> Копіювати regex
                </Button>
                <Button
                  disabled={!canApply}
                  onClick={() =>
                    work(async () => {
                      await onApply(pattern);
                      toastGlobal("Патерн збережено для «" + scriptName + "»");
                    })
                  }
                >
                  <Save size={14} /> Зберегти для скрипта
                </Button>
                <Button kind="primary" disabled={!canQueue} onClick={queueFlag}>
                  <Send size={14} /> Прапор → автосабміт
                </Button>
              </div>
              {analysis && (
                <div className="grep-result" aria-live="polite">
                  <Badge tone={analysis.unique ? "green" : "amber"}>
                    {analysis.unique
                      ? "1 точний збіг · зайвих немає"
                      : `${analysis.count}${analysis.truncated ? "+" : ""} збіг(ів) · уточни патерн`}
                  </Badge>
                  <OutputPreview text={source} result={analysis} />
                </div>
              )}
              {secondResult && (
                <div className="grep-result" aria-live="polite">
                  <span>
                    Другий зразок: {secondResult.count} збіг(ів) — звір виділені
                    значення
                  </span>
                  <OutputPreview text={second} result={secondResult} />
                </div>
              )}
              {command && (
                <label>
                  GNU grep · виводить лише прапор
                  <div className="field-actions">
                    <input
                      aria-label="Grep command"
                      className="mono"
                      readOnly
                      value={command}
                    />
                    <Button onClick={() => copy(command)}>
                      <Copy size={14} /> Копіювати
                    </Button>
                  </div>
                </label>
              )}
              {generated && (
                <details>
                  <summary>Формат для Flag Manager</summary>
                  <p className="setup-help">
                    Контекстний патерн належить цьому скрипту. Flag Manager
                    окремо перевіряє повне значення за форматом змагання.
                    {generated.accepted_by_configured_format
                      ? " Виділений прапор відповідає поточному формату."
                      : " Виділений прапор не відповідає поточному формату або формат ще не заданий."}
                  </p>
                  <input
                    aria-label="Suggested flag format"
                    className="mono"
                    value={generated.format_pattern}
                    readOnly
                  />
                  <Button
                    disabled={busy || !analysis?.unique}
                    onClick={() =>
                      work(async (id) => {
                        const cfg = await api("/settings");
                        await api("/settings", "PUT", {
                          ...cfg,
                          flag_pattern: generated.format_pattern,
                        });
                        if (id === request.current)
                          setGenerated({
                            ...generated,
                            accepted_by_configured_format: true,
                            configured_format: generated.format_pattern,
                          });
                        qc.invalidateQueries();
                        toastGlobal("Формат флага збережено у Settings");
                      })
                    }
                  >
                    Застосувати формат у Settings
                  </Button>
                </details>
              )}
              {scriptName && (
                <p className="setup-help">
                  Скрипт: {scriptName}. Наступні запуски витягуватимуть прапори
                  з кожного рядка stdout за збереженим regex → Flag Manager →
                  дедуплікація.
                </p>
              )}
            </>
          )}
          {!!pattern && (
            <ParserCorpus
              pattern={pattern}
              text={source}
              expected={selected}
              onPattern={(value) => {
                request.current++;
                setPattern(value);
                setAnalysis(null);
                setSecondResult(null);
                setCommand("");
              }}
            />
          )}
          {!generated && !pattern && (
            <Button
              disabled={!extractor}
              onClick={() => {
                setPattern(extractor || "");
              }}
            >
              Відкрити збережений патерн скрипта
            </Button>
          )}
          {queueMessage && (
            <div
              className="grep-result"
              aria-live="polite"
              data-testid="grep-submit-receipt"
            >
              <p>{queueMessage}</p>
              {receipt && (
                <Badge
                  tone={
                    receipt.status === "Accepted"
                      ? "green"
                      : ["Rejected", "Error", "Expired"].includes(
                            receipt.status,
                          )
                        ? "red"
                        : "amber"
                  }
                >
                  {receipt.status} · раунд {receipt.round} · спроб{" "}
                  {receipt.attempts}
                </Badge>
              )}
              {receipt?.response && (
                <span className="setup-help">{receipt.response}</span>
              )}
              {readiness &&
                (!readiness.auto_submit || !readiness.queue_ready) &&
                receipt?.status === "New" && (
                  <p className="setup-help">
                    Прапор у черзі. Увімкни автосабміт у Settings після усунення
                    блокерів; він має встигнути в поточний раунд.
                  </p>
                )}
            </div>
          )}
          {error && (
            <p className="grep-error" role="alert">
              {error}
            </p>
          )}
          <ContextHelp topic="parser" />
        </div>
      </Section>
    </div>
  );
}

function OutputPreview({ text, result }: { text: string; result: Analysis }) {
  const chars = Array.from(text);
  const content = [];
  let offset = 0;
  for (const match of result.matches) {
    content.push(chars.slice(offset, match.start).join(""));
    content.push(<mark key={match.start}>{match.value}</mark>);
    offset = match.end;
  }
  content.push(chars.slice(offset).join(""));
  return (
    <pre className="grep-preview" data-testid="grep-preview">
      {content}
    </pre>
  );
}
