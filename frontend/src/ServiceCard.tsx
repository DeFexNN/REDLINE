import { Globe2, Server, ArrowUpRight } from "lucide-react";
import { NativeScanners } from "./NativeScanners";
export function ServiceCard({ result }: { result: any }) {
  const web = ["http", "https"].includes(result.protocol);
  const address = `${result.host}:${result.port}`;
  const tech = [
    ...new Set<string>([
      ...(result.native_fingerprint?.technologies || []),
      ...(result.technologies || []).map((t: any) =>
        [t.product, t.version].filter(Boolean).join(" "),
      ),
    ]),
  ];
  const state = result.assessment?.status;
  return (
    <article className="scan-service-card">
      <header className="scan-service-header">
        <div className="scan-service-identity">
          <span className="service-symbol">
            {web ? <Globe2 size={27} /> : <Server size={27} />}
          </span>
          <div>
            <span className="scan-eyebrow">
              {web ? "ВЕБСЕРВІС" : "СЕРВІС"} · {result.protocol.toUpperCase()}
            </span>
            <h2>{address}</h2>
            <p>
              {result.title ||
                result.native_fingerprint?.title ||
                result.product ||
                "Знайдений сервіс"}
            </p>
          </div>
        </div>
        <div className="scan-service-meta">
          {web && (
            <a
              href={`${result.protocol}://${address}/`}
              target="_blank"
              rel="noreferrer"
            >
              Відкрити сайт
              <ArrowUpRight size={16} />
            </a>
          )}
          <span
            className={`scan-status ${state === "Running" ? "running" : state === "Partial" || state === "Failed" ? "partial" : "discovered"}`}
          >
            {state === "Running"
              ? "Перевіряємо"
              : state === "Partial" || state === "Failed"
                ? "Є пропущені перевірки"
                : "Сервіс доступний"}
          </span>
        </div>
      </header>
      <div className="service-technologies">
        <span>Визначено:</span>
        {tech.length ? (
          tech.slice(0, 8).map((t) => (
            <span className="technology-chip" key={t}>
              {t}
            </span>
          ))
        ) : (
          <span className="technology-chip">
            {result.product || "Технології не визначено"}
          </span>
        )}
        {result.native_fingerprint?.status && (
          <span className="technology-chip">
            HTTP {result.native_fingerprint.status}
          </span>
        )}
      </div>
      {web ? (
        <NativeScanners
          host={result.host}
          port={result.port}
          runs={result.assessment?.native_runs}
          urls={result.assessment?.discovered_urls}
        />
      ) : (
        <div className="scan-empty">
          <h4>Це не вебсервіс</h4>
          <p>Вебінструменти для нього не запускалися.</p>
          <pre>
            {result.banner ||
              "З’єднання встановлено, але відповіді з назвою сервісу немає."}
          </pre>
        </div>
      )}
    </article>
  );
}
