import { api } from "./api";
import { action, Badge, Button } from "./ui";
import { navigate, openProject } from "./handoff";
import { RunAnswer } from "./RunAnswer";

export function MethodResult({ check, label }: { check: any; label: string }) {
  return (
    <details className="method-result">
      <summary>
        <Badge tone={check.state === "Confirmed" ? "green" : "amber"}>
          {label}
        </Badge>{" "}
        {check.name}
      </summary>
      <p>{check.detail}</p>
      {check.method_run_id ? (
        <>
          <p>Тут — запити й відповіді саме цієї перевірки.</p>
          <RunAnswer key={check.method_run_id} runId={check.method_run_id} />
          <Button
            onClick={() =>
              action(async () => {
                const script = await api(
                  `/preparation/methods/${check.method_run_id}/script`,
                  "POST",
                );
                navigate(1);
                requestAnimationFrame(() => openProject(script));
              })
            }
          >
            Змінити й спробувати самому
          </Button>
        </>
      ) : check.run_id ? (
        <RunAnswer
          key={check.run_id}
          runId={check.run_id}
          scriptId={check.script_id}
        />
      ) : (
        <p>
          Окремого запису запитів немає. Для старого результату повтори
          перевірку IP.
        </p>
      )}
    </details>
  );
}
