import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { action, Badge, Button } from "./ui";

const names: Record<string, string> = {
  exploitdb: "Exploit-DB",
  nuclei: "Nuclei",
  metasploit: "Metasploit",
  "github-pocs": "Приклади з GitHub",
  vulhub: "Vulhub",
  payloads: "PayloadsAllTheThings",
  vulncheck: "VulnCheck",
};
const kinds: Record<string, string> = {
  script: "Приклад коду",
  template: "Файл перевірки для Nuclei",
  module: "Частина Metasploit",
  link: "Посилання на приклад",
  guide: "Пояснення та приклади",
};

export function LibraryEntry({ entry }: { entry: any }) {
  const [text, setText] = useState<string | null>(null);
  const [truncated, setTruncated] = useState(false);
  return (
    <div className="library-entry" style={{ marginBottom: 16 }}>
      <strong>{entry.title}</strong>
      <p>
        <Badge>{names[entry.source] || entry.source}</Badge> {kinds[entry.kind]}
      </p>
      {entry.codes && <p className="mono">{entry.codes}</p>}
      <p className="setup-help">
        Не перевірено нашою командою. Збіг назви чи версії ще не означає, що це
        спрацює.
      </p>
      {!!entry.restricted && (
        <p>Може порушувати правила змагання: не запускай.</p>
      )}
      <div className="toolbar">
        {entry.kind !== "link" && (
          <Button
            onClick={() =>
              action(async () => {
                const data = await api(
                  `/preparation/library/text?entry_id=${encodeURIComponent(entry.id)}`,
                );
                setText(data.text);
                setTruncated(data.truncated);
              })
            }
          >
            {entry.kind === "guide" ? "Прочитати" : "Подивитися код"}
          </Button>
        )}
        <a href={entry.url} target="_blank" rel="noopener noreferrer">
          Джерело
        </a>
      </div>
      {text !== null && (
        <div>
          {entry.kind === "module" && (
            <p>
              Цей файл потребує Metasploit. Сам по собі він не запускається.
            </p>
          )}
          {entry.kind === "template" && (
            <p>
              Це опис перевірки для Nuclei. Це не готовий скрипт отримання
              флага.
            </p>
          )}
          <textarea
            aria-label={`Код з бібліотеки ${entry.id}`}
            readOnly
            value={text}
            rows={12}
            spellCheck={false}
            style={{ width: "100%", fontFamily: "monospace" }}
          />
          {truncated && <p>Файл великий. Показано тільки початок.</p>}
          <div className="toolbar">
            <Button
              onClick={() =>
                action(
                  () => navigator.clipboard.writeText(text),
                  "Код скопійовано",
                )
              }
            >
              {entry.kind === "guide" ? "Скопіювати текст" : "Скопіювати код"}
            </Button>
            <Button onClick={() => setText(null)}>Сховати код</Button>
          </div>
        </div>
      )}
    </div>
  );
}

export function ScriptLibrary() {
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("");
  const [results, setResults] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const { data: stats } = useQuery<any>({
    queryKey: ["script-library-stats"],
    queryFn: () => api("/preparation/library/stats"),
  });
  async function search(offset = 0) {
    setBusy(true);
    try {
      setResults(
        await api(
          `/preparation/library?q=${encodeURIComponent(query)}&source=${encodeURIComponent(source)}&offset=${offset}`,
        ),
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <details className="form script-library">
      <summary>Велика бібліотека скриптів і перевірок</summary>
      {stats?.available ? (
        <p>
          Файлів: {stats.files.toLocaleString("uk-UA")}. Додаткових посилань:{" "}
          {stats.links.toLocaleString("uk-UA")}. Пояснень:{" "}
          {(stats.guides || 0).toLocaleString("uk-UA")}.
        </p>
      ) : (
        <p>Бібліотеку ще не підключено.</p>
      )}
      <p>
        Введи назву сервісу, версію або номер помилки. Наприклад: nginx, Tomcat
        або CVE-2021-41773.
      </p>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          action(() => search());
        }}
      >
        <label>
          Що шукаємо?
          <input
            aria-label="Пошук у бібліотеці"
            maxLength={200}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </label>
        <label>
          Звідки взято
          <select
            aria-label="Джерело бібліотеки"
            value={source}
            onChange={(e) => setSource(e.target.value)}
          >
            <option value="">Усі джерела</option>
            {stats?.sources?.map((s: any) => (
              <option key={s.name} value={s.name}>
                {names[s.name] || s.name} ({s.entries})
              </option>
            ))}
          </select>
        </label>
        <Button type="submit" disabled={busy || !stats?.available}>
          {busy ? "Шукаю…" : "Знайти скрипти"}
        </Button>
      </form>
      <p className="setup-help">
        Під час перевірки IP програма сама виконує підтримувані прості
        перевірки. Інший код потрібно підготувати й перевірити. Кожен файл має
        своє джерело.
      </p>
      {results && (
        <div>
          <p>
            Знайдено записів: {results.total}. Показано {results.items.length}.
          </p>
          {!results.items.length && (
            <p>Такого запису поки немає. Спробуй коротшу назву.</p>
          )}
          {results.items.map((entry: any) => (
            <LibraryEntry key={entry.id} entry={entry} />
          ))}
          <div className="toolbar">
            <Button
              disabled={busy || !results.offset}
              onClick={() =>
                action(() => search(Math.max(0, results.offset - 30)))
              }
            >
              Назад
            </Button>
            <Button
              disabled={
                busy ||
                results.offset + 30 >= results.total ||
                results.offset >= 10000
              }
              onClick={() => action(() => search(results.offset + 30))}
            >
              Ще записи
            </Button>
          </div>
        </div>
      )}
    </details>
  );
}
