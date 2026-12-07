import { action, Button } from "./ui";
import { MethodResult } from "./MethodResult";

export function WebMap({ map }: { map: any }) {
  return (
    <details className="web-map">
      <summary>
        Карта сайту · сторінок і файлів: {map.pages.length} · схоже на флаг:{" "}
        {map.flag_candidates}
      </summary>
      <p>
        {map.status === "Running"
          ? "Збираю карту…"
          : map.status === "Partial"
            ? "Карту зібрано частково. Повтори перевірку IP — програма продовжить із невідкритих посилань."
            : "Карту зібрано за знайденими посиланнями."}
      </p>
      <p>{map.note}</p>
      <p>
        «Схоже на флаг» — підказка для перевірки. Автоматичний збір використовує
        налаштований формат флага.
      </p>
      <Button
        onClick={() =>
          action(async () => {
            await navigator.clipboard.writeText(JSON.stringify(map, null, 2));
          }, "Карту скопійовано")
        }
      >
        Скопіювати карту
      </Button>
      <p>
        Розкрий шлях, щоб побачити HTML або код, скопіювати відповідь чи
        створити свій запит.
      </p>
      {map.pages.map((page: any) => (
        <MethodResult
          key={page.path}
          label={`HTTP ${page.status}`}
          check={{
            id: page.path,
            name: page.path,
            state: page.flag_candidates ? "Matched" : "Available",
            method_run_id: page.run_id,
            detail: `${page.kind} · ${page.bytes} байт · схоже на флаг: ${page.flag_candidates}${page.truncated ? " · великий файл: показана частина" : ""}`,
          }}
        />
      ))}
      <details>
        <summary>Звідки знайдені шляхи й запити ({map.links.length})</summary>
        {map.links.map((link: any, index: number) => (
          <p key={index}>
            <code>{link.from}</code> → <code>{link.to}</code>
            <br />
            {link.method} · {link.source}
            {link.note ? ` · ${link.note}` : ""}
          </p>
        ))}
      </details>
      <details>
        <summary>Форми ({map.forms.length})</summary>
        <p>Форми збережені для перегляду, автоматично не надсилалися.</p>
        {map.forms.map((form: any, index: number) => (
          <p key={index}>
            <code>{form.page}</code> → {form.method}{" "}
            <code>{form.action || "ця сама сторінка"}</code>
            <br />
            Поля: {form.fields.join(", ") || "немає"}
          </p>
        ))}
      </details>
    </details>
  );
}
