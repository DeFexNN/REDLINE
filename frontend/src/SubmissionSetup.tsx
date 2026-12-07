import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import { action, Badge, Button, qc, Section } from "./ui";

export function SubmissionSetup() {
  const [roundURL, setRoundURL] = useState("");
  const [submitURL, setSubmitURL] = useState("");
  const [token, setToken] = useState("");
  const [pattern, setPattern] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const loaded = useRef(false);
  const { data: profile } = useQuery<any>({
    queryKey: ["simple-setup"],
    queryFn: () => api("/competition/simple-setup"),
  });
  const { data: saved } = useQuery<any>({
    queryKey: ["settings"],
    queryFn: () => api("/settings"),
  });
  const { data: report } = useQuery<any>({
    queryKey: ["competition-readiness"],
    queryFn: () => api("/competition/readiness"),
    refetchInterval: 2000,
  });
  useEffect(() => {
    if (!saved || loaded.current) return;
    loaded.current = true;
    const url = (e: any) =>
      e
        ? (e.origin || saved.base_url) + e.path + (e.query ? "?" + e.query : "")
        : "";
    setRoundURL(url(saved.endpoints.round));
    setSubmitURL(url(saved.endpoints.submit));
    setPattern(saved.flag_pattern);
  }, [saved]);
  const connect = (practice = false) =>
    action(async () => {
      setBusy(true);
      setMessage("");
      try {
        const result = await api(
          "/competition/connect",
          "POST",
          practice
            ? { use_practice: true }
            : {
                round_url: roundURL.trim(),
                submit_url: submitURL.trim(),
                token,
                flag_pattern: pattern,
              },
        );
        setToken("");
        if (result.round_url) setRoundURL(result.round_url);
        if (result.submit_url) setSubmitURL(result.submit_url);
        if (result.flag_pattern) setPattern(result.flag_pattern);
        setMessage(result.message);
        await qc.invalidateQueries({ queryKey: ["settings"] });
        await qc.invalidateQueries({ queryKey: ["competition-readiness"] });
      } finally {
        setBusy(false);
      }
    });
  return (
    <Section label="ЗДАЧА ФЛАГІВ">
      <div className="form">
        <Badge tone={report?.auto_submit ? "green" : "amber"}>
          {report?.auto_submit
            ? "Автоматична здача ввімкнена"
            : "Здачу ще не ввімкнено"}
        </Badge>
        <p>
          Для перевірки IP ці поля не потрібні. Заповни їх, коли організатор
          дасть адреси для здачі флагів.
        </p>
        {profile?.practice_available && (
          <Button kind="primary" disabled={busy} onClick={() => connect(true)}>
            Підставити навчальні дані
          </Button>
        )}
        <label>
          Адреса раунду (GET)
          <input
            aria-label="Адреса раунду (GET)"
            placeholder="Посилання від організатора"
            value={roundURL}
            onChange={(e) => setRoundURL(e.target.value)}
          />
        </label>
        <label>
          Адреса здачі флагів (POST)
          <input
            aria-label="Адреса здачі флагів (POST)"
            placeholder="Друге посилання від організатора"
            value={submitURL}
            onChange={(e) => setSubmitURL(e.target.value)}
          />
        </label>
        <label>
          Токен команди
          <input
            aria-label="Токен команди"
            type="password"
            autoComplete="off"
            maxLength={64}
            placeholder="64 символи; якщо вже збережено — залиш порожнім"
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
        </label>
        <p className="setup-help">
          У правилах: токен — перші 64 символи приватного SSH-ключа. Повний ключ
          сюди не вставляй. Якщо в цих символах є перенос рядка, уточни токен в
          організатора.
        </p>
        <details>
          <summary>Формат флага, якщо його вже оголосили</summary>
          <label>
            Шаблон флага
            <input
              aria-label="Шаблон флага"
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder="Залиш порожнім, якщо ще невідомий"
            />
          </label>
          <p>
            Потрібен для автоматичного пошуку флагів у відповідях. У rules.txt
            його поки немає.
          </p>
        </details>
        <Button
          kind="primary"
          disabled={busy || !roundURL.trim() || !submitURL.trim()}
          onClick={() => connect()}
        >
          {busy ? "Підключаю…" : "Підключити здачу флагів"}
        </Button>
        {message && <p role="status">{message}</p>}
        <p className="setup-help">
          Раунд — 5 хвилин. Старі флаги не здаються. Якщо відповідь про здачу
          незрозуміла, програма зупинить здачу й покаже помилку.
        </p>
      </div>
    </Section>
  );
}
