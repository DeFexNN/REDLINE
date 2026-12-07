import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { action, Button, qc } from "./ui";

export function BrowserAuth({
  host,
  port,
  busy,
  onBrowserActive,
  openSignal = 0,
}: {
  host: string;
  port: number;
  busy: boolean;
  onBrowserActive: (active: boolean) => void;
  openSignal?: number;
}) {
  const details = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    if (openSignal && details.current) {
      details.current.open = true;
      details.current.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }, [openSignal]);
  const [open, setOpen] = useState(false);
  const [cookie, setCookie] = useState("");
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");
  const query = `host=${encodeURIComponent(host)}&port=${port}`;
  const key = ["scanner-auth", host, port];
  const { data: auth } = useQuery({
    queryKey: key,
    queryFn: () => api(`/scanners/auth?${query}`),
    enabled: open,
    refetchInterval: open ? 2000 : false,
  });
  useEffect(
    () => onBrowserActive(!!auth?.browser),
    [auth?.browser, onBrowserActive],
  );
  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: key });
    await qc.invalidateQueries({ queryKey: ["scanner-jobs"] });
  };
  const perform = (fn: () => Promise<void>) =>
    action(async () => {
      setPending(true);
      setMessage("");
      try {
        await fn();
        await refresh();
      } finally {
        setPending(false);
      }
    });
  return (
    <details
      className="scanner-auth-panel"
      ref={details}
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary>Вхід на сайт і кукі</summary>
      <p>
        Відкрий чистий браузер, зареєструйся або увійди. Потім повернись сюди й
        натисни збереження.
      </p>
      {auth?.configured && (
        <p role="status">
          Вхід збережено. Кукі: {auth.count}. Сканери використають їх лише для{" "}
          {host}:{port}.
        </p>
      )}
      <div className="toolbar">
        <Button
          disabled={pending || busy || !!auth?.browser || !auth?.browser_ready}
          onClick={() =>
            perform(async () => {
              await api("/scanners/auth/browser", "POST", { host, port });
              setMessage("Відкриваю окреме вікно. Увійди в ньому на сайт.");
            })
          }
        >
          Відкрити чистий браузер
        </Button>
        {auth?.browser && (
          <>
            <Button
              disabled={pending || auth.browser.status === "Queued"}
              onClick={() =>
                perform(async () => {
                  await api(
                    `/scanners/auth/browser/${auth.browser.run_id}/save`,
                    "POST",
                  );
                  setMessage("Кукі збережено. sqlmap запущено.");
                })
              }
            >
              Я ввійшов — зберегти кукі й запустити sqlmap
            </Button>
            <Button
              disabled={pending}
              onClick={() =>
                perform(async () => {
                  await api(`/runs/${auth.browser.run_id}/stop`, "POST");
                  setMessage("Окремий браузер закрито.");
                })
              }
            >
              Закрити окремий браузер
            </Button>
          </>
        )}
      </div>
      {auth && !auth.browser_ready && (
        <p>Окремий браузер ще не налаштовано. Кукі можна вставити нижче.</p>
      )}
      <label>
        Або встав кукі вручну
        <input
          aria-label={`Кукі для ${host}:${port}`}
          type="password"
          autoComplete="off"
          placeholder="session=…; token=…"
          value={cookie}
          onChange={(e) => setCookie(e.target.value)}
        />
      </label>
      <div className="toolbar">
        <Button
          disabled={pending || !cookie.trim()}
          onClick={() =>
            perform(async () => {
              await api("/scanners/auth", "POST", { host, port, cookie });
              setCookie("");
              setMessage("Кукі збережено. Можна запускати перевірку.");
            })
          }
        >
          Зберегти кукі
        </Button>
        <Button
          disabled={pending || !auth?.configured}
          onClick={() =>
            perform(async () => {
              await api(`/scanners/auth?${query}`, "DELETE");
              setMessage("Збережені кукі видалено.");
            })
          }
        >
          Видалити кукі
        </Button>
      </div>
      {message && <p role="status">{message}</p>}
      <small>Nuclei: 105 секунд на весь запуск, 5 секунд на один запит.</small>
    </details>
  );
}
