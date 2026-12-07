import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import Editor from "@monaco-editor/react";
import { SafeDiff as DiffEditor } from "./SafeDiff";
import {
  Activity,
  Check,
  Code2,
  Download,
  GitPullRequest,
  Plus,
  Play,
  RotateCcw,
  Save,
  Shield,
  TerminalSquare,
  TriangleAlert,
} from "lucide-react";
import { api, type Doc } from "./api";
import { PatchWizard } from "./OperatorTools";
import { takePatch } from "./handoff";
import {
  action,
  Badge,
  Button,
  Empty,
  qc,
  Section,
  toastGlobal,
  useDocs,
} from "./ui";

export function Comments({ kind, id }: { kind: string; id: number }) {
  const { data: items = [] } = useQuery<Doc[]>({
    queryKey: ["comments", kind, id],
    queryFn: () => api(`/comments/${kind}/${id}`),
    refetchInterval: 5000,
  });
  const [text, setText] = useState("");
  return (
    <div className="comments">
      <h3>TEAM COMMENTS</h3>
      {items.map((c) => (
        <div key={c.id}>
          <strong>{c.body.author}</strong>
          <span>{new Date(c.body.created * 1000).toLocaleString()}</span>
          <p>{c.body.text}</p>
        </div>
      ))}
      <form
        className="inline"
        onSubmit={(e) => {
          e.preventDefault();
          action(async () => {
            await api(`/comments/${kind}/${id}`, "POST", { text });
            setText("");
          }, "Comment added");
        }}
      >
        <input
          aria-label="Comment"
          required
          placeholder="Add a team comment"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <Button type="submit">Post</Button>
      </form>
    </div>
  );
}

export function DefensePanel({ data }: any) {
  const { data: docs = [] } = useDocs("services");
  const [selected, setSelected] = useState<number | null>(null),
    [name, setName] = useState(""),
    [config, setConfig] = useState(
      '{"url":"","owner":"","expected_status":200,"integrity_paths":[]}',
    ),
    [rev, setRev] = useState(1),
    [result, setResult] = useState("");
  const service = data.services.find((s: any) => s.id === selected);
  async function operate(operation: string) {
    return action(async () => {
      if (!selected) throw new Error("Select a service first");
      if (
        operation === "restart" &&
        !window.confirm(
          `Restart ${service?.name}? This is a manual operation on your own service.`,
        )
      )
        return;
      const r = await api(`/services/${selected}/admin`, "POST", {
        operation,
        confirmed: operation === "restart",
      });
      setResult(r.stdout + (r.stderr ? "\nSTDERR\n" + r.stderr : ""));
    }, "SSH operation completed");
  }
  return (
    <>
      <Section
        label="OWN SERVICE INVENTORY"
        aside={
          <Button
            onClick={() => {
              setSelected(null);
              setName("");
              setConfig(
                '{"url":"","owner":"","expected_status":200,"integrity_paths":[]}',
              );
              setRev(1);
            }}
          >
            <Plus size={14} />
            New service
          </Button>
        }
      >
        <table>
          <thead>
            <tr>
              <th>SERVICE / OWNER</th>
              <th>OFFICIAL CHECKER</th>
              <th>LOCAL HEALTH</th>
              <th>LAST LOCAL RESPONSE</th>
              <th>OPERATIONS</th>
            </tr>
          </thead>
          <tbody>
            {data.services.map((s: any) => (
              <tr
                key={s.id}
                className={selected === s.id ? "selected-row" : ""}
              >
                <td>
                  <button
                    className="text-btn"
                    onClick={() => {
                      const d = docs.find((d) => d.id === s.id);
                      setSelected(s.id);
                      setName(s.name);
                      setConfig(JSON.stringify(s.body, null, 2));
                      setRev(d?.revision || 1);
                    }}
                  >
                    {s.name} / {s.body.owner || "unassigned"}
                  </button>
                </td>
                <td>
                  <Badge
                    tone={
                      s.official?.state === "UP"
                        ? "green"
                        : s.official?.state === "DOWN"
                          ? "red"
                          : "muted"
                    }
                  >
                    {s.official
                      ? s.official.state + " · " + s.official.sla + "%"
                      : "UNKNOWN"}
                  </Badge>
                </td>
                <td>
                  <Badge tone={s.local?.state === "UP" ? "green" : "muted"}>
                    {s.local?.state || "UNKNOWN"}
                  </Badge>
                </td>
                <td className="mono dim">
                  {s.local?.latency != null ? s.local.latency + " ms" : "—"}
                </td>
                <td>
                  <Button
                    onClick={() =>
                      action(
                        () => api(`/services/${s.id}/check`, "POST"),
                        "Local check completed",
                      )
                    }
                  >
                    <Activity size={13} />
                    Check
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!data.services.length && (
          <Empty>Register your own services below.</Empty>
        )}
      </Section>
      <div className="two-col">
        <Section
          label={selected ? "SERVICE CONFIGURATION" : "REGISTER OWN SERVICE"}
        >
          <div className="form">
            <label>
              Name
              <input
                aria-label="Service name"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <Editor
              height="330px"
              theme="vs-dark"
              language="json"
              value={config}
              onChange={(v) => setConfig(v || "")}
              options={{ minimap: { enabled: false }, fontSize: 12 }}
            />
            <Button
              kind="primary"
              disabled={!name}
              onClick={() =>
                action(async () => {
                  const d = await api(
                    "/documents/services" + (selected ? "/" + selected : ""),
                    selected ? "PUT" : "POST",
                    { name, body: JSON.parse(config), revision: rev },
                  );
                  setSelected(d.id);
                  setRev(d.revision);
                }, "Service configuration saved")
              }
            >
              <Save size={14} />
              Validate & save
            </Button>
            <details>
              <summary>SSH and TCP configuration format</summary>
              <pre>
                {JSON.stringify(
                  {
                    url: "http://10.20.0.2:8080/health",
                    owner: "defense",
                    tcp: { host: "10.20.0.2", port: 8080 },
                    ssh: {
                      host: "10.20.0.2",
                      port: 22,
                      username: "operator",
                      key_secret: "own-service-key",
                      host_key: "ssh-ed25519 <public-host-key>",
                    },
                    source_root: "/srv/my-service",
                    unit: "my-service.service",
                    integrity_paths: ["service.py"],
                  },
                  null,
                  2,
                )}
              </pre>
              <p>
                Register the address, port and purpose in Settings.allowed_tcp.
                SSH keys and the organizer's public host key must be provided
                explicitly.
              </p>
            </details>
          </div>
        </Section>
        <Section
          label="OWN-MACHINE DIAGNOSTICS"
          aside={<Badge>PINNED SSH · FIXED COMMANDS</Badge>}
        >
          <div className="form">
            <p className="muted">
              Select a service above. Diagnostics are read-only; restart
              requires separate manual confirmation. Output is redacted before
              storage.
            </p>
            <div className="toolbar">
              {["telemetry", "containers", "service-logs"].map((op) => (
                <Button
                  key={op}
                  disabled={!selected}
                  onClick={() => operate(op)}
                >
                  <TerminalSquare size={13} />
                  {op}
                </Button>
              ))}
              <Button disabled={!selected} onClick={() => operate("restart")}>
                <RotateCcw size={13} />
                Restart unit
              </Button>
              <Button
                disabled={!selected}
                onClick={() =>
                  action(
                    async () =>
                      setResult(
                        JSON.stringify(
                          await api(`/services/${selected}/integrity`, "POST"),
                          null,
                          2,
                        ),
                      ),
                    "Integrity baseline checked",
                  )
                }
              >
                <Shield size={13} />
                Integrity check
              </Button>
            </div>
            <pre className="output-box">
              {result || "No operation selected."}
            </pre>
            <p className="muted">
              Telemetry includes UTC time, process CPU/RAM, disk usage and
              container state. File checks compare configured paths to their
              previous fingerprint and round.
            </p>
          </div>
        </Section>
      </div>
    </>
  );
}

export function PatchPanel() {
  const { data: patches = [] } = useDocs("patches");
  const { data: services = [] } = useDocs("services");
  const { data: runs = [] } = useQuery<any[]>({
    queryKey: ["runs"],
    queryFn: () => api("/runs"),
    refetchInterval: 2000,
  });
  const [selected, setSelected] = useState<Doc | null>(null),
    [name, setName] = useState(""),
    [serviceId, setServiceId] = useState(""),
    [path, setPath] = useState("service.py"),
    [language, setLanguage] = useState("python"),
    [original, setOriginal] = useState(""),
    [modified, setModified] = useState(""),
    [testCode, setTestCode] = useState(
      'import service\nassert service.health()\nprint("Regression checks passed")\n',
    );
  const current = patches.find((p) => p.id === selected?.id) || selected;
  const [testSecrets, setTestSecrets] = useState<Record<string, string>>({});
  const run = runs.find((r) => r.id === current?.body.test_run_id);
  const body = () => ({
    service_id: +serviceId,
    path,
    language,
    original,
    modified,
    test_code: testCode,
    test_secrets: testSecrets,
  });
  const save = async () => {
    if (!serviceId) throw new Error("Select a service");
    const d = await api(
      "/documents/patches" + (current ? "/" + current.id : ""),
      current ? "PUT" : "POST",
      { name, body: body(), revision: current?.revision || 1 },
    );
    setSelected(d);
    qc.invalidateQueries();
    return d;
  };
  const dirty =
    !!current &&
    [
      "service_id",
      "path",
      "language",
      "original",
      "modified",
      "test_code",
    ].some((k) => current.body[k] !== (body() as any)[k]);
  function open(p: Doc) {
    setSelected(p);
    setName(p.name);
    setServiceId(String(p.body.service_id || ""));
    setPath(p.body.path || "service.py");
    setLanguage(p.body.language || "python");
    setOriginal(p.body.original || "");
    setModified(p.body.modified || "");
    setTestCode(p.body.test_code || "");
    setTestSecrets(p.body.test_secrets || {});
  }
  function acceptDraft(value: any) {
    setSelected(null);
    if (value.name !== undefined) setName(value.name);
    if (value.service_id) setServiceId(String(value.service_id));
    if (value.path) setPath(value.path);
    if (value.language) setLanguage(value.language);
    if (value.original !== undefined) setOriginal(value.original);
    if (value.modified !== undefined) setModified(value.modified);
    if (value.test_code !== undefined) setTestCode(value.test_code);
    if (value.test_secrets) setTestSecrets(value.test_secrets);
  }
  useEffect(() => {
    const consume = () => {
      const value = takePatch();
      if (value) acceptDraft(value);
    };
    consume();
    window.addEventListener("adcc:patch-draft", consume);
    return () => window.removeEventListener("adcc:patch-draft", consume);
  }, []);
  return (
    <>
      <div className="toolbar">
        <select
          aria-label="Saved patch"
          value={current?.id || ""}
          onChange={(e) => {
            const p = patches.find((p) => p.id === +e.target.value);
            if (p) open(p);
          }}
        >
          <option value="">New patch proposal</option>
          {patches.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} / {p.body.status}
            </option>
          ))}
        </select>
        <Button
          onClick={() => {
            setSelected(null);
            setName("");
            setOriginal("");
            setModified("");
          }}
        >
          <Plus size={14} />
          New proposal
        </Button>
        {current && (
          <Badge tone={current.body.status === "Applied" ? "green" : "amber"}>
            {current.body.status}
          </Badge>
        )}
        <div className="spacer" />
        {run && (
          <Badge tone={run.status === "Succeeded" ? "green" : "amber"}>
            REGRESSION: {run.status}
          </Badge>
        )}
      </div>
      <PatchWizard onDraft={acceptDraft} />
      <Section label="PATCH REVIEW / BACKUP / CONTROLLED DEPLOYMENT">
        <div className="inline-form">
          <label>
            Proposal name
            <input
              aria-label="Patch name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label>
            Own service
            <select
              aria-label="Patch service"
              value={serviceId}
              onChange={(e) => setServiceId(e.target.value)}
            >
              <option value="">Select service</option>
              {services.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            File relative to source_root
            <input value={path} onChange={(e) => setPath(e.target.value)} />
          </label>
          <label>
            Language
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
            >
              {["python", "bash", "javascript", "go"].map((l) => (
                <option key={l}>{l}</option>
              ))}
            </select>
          </label>
          <Button
            disabled={!serviceId}
            onClick={() =>
              action(async () => {
                const r = await api(`/services/${serviceId}/source`, "POST", {
                  path,
                });
                setOriginal(r.content);
                setModified(r.content);
              }, "Current source loaded")
            }
          >
            <Download size={14} />
            Read source
          </Button>
        </div>
        <div className="diff-inputs">
          <label>
            Reviewed original
            <textarea
              aria-label="Original source"
              rows={6}
              value={original}
              onChange={(e) => setOriginal(e.target.value)}
            />
          </label>
          <label>
            Proposed source
            <textarea
              aria-label="Proposed source"
              rows={6}
              value={modified}
              onChange={(e) => setModified(e.target.value)}
            />
          </label>
        </div>
        <DiffEditor
          height="290px"
          theme="vs-dark"
          language={language}
          original={original}
          modified={modified}
          options={{ readOnly: true }}
        />
        <div className="form">
          <label>
            Regression tests — run alongside the proposed file in the isolated
            worker
            <textarea
              aria-label="Patch regression tests"
              rows={6}
              value={testCode}
              onChange={(e) => setTestCode(e.target.value)}
            />
          </label>
          <div className="toolbar">
            <Button
              kind="primary"
              disabled={
                !name ||
                !serviceId ||
                ["Applied", "Applying", "NeedsReview"].includes(
                  current?.body.status || "",
                )
              }
              onClick={() => action(save, "Proposal version saved")}
            >
              <Save size={14} />
              Save proposal
            </Button>
            <Button
              disabled={
                !name ||
                !testCode ||
                ["Applied", "Applying", "NeedsReview"].includes(
                  current?.body.status || "",
                )
              }
              onClick={() =>
                action(async () => {
                  const d = await save();
                  return api(`/patches/${d.id}/test`, "POST", { timeout: 120 });
                }, "Regression test queued")
              }
            >
              <Play size={13} />
              Run regression tests
            </Button>
            <Button
              disabled={
                !current ||
                dirty ||
                run?.status !== "Succeeded" ||
                !["Proposed", "RolledBack"].includes(current.body.status)
              }
              onClick={() => {
                if (
                  window.confirm(
                    `Apply reviewed patch "${name}" to service #${serviceId}, file ${path}? A backup will be saved before writing.`,
                  )
                )
                  action(
                    () =>
                      api(`/patches/${current!.id}/apply`, "POST", {
                        confirmed: true,
                      }),
                    "Patch applied; inspect post-deployment health",
                  );
              }}
            >
              <GitPullRequest size={14} />
              Approve & apply
            </Button>
            <Button
              kind="danger-outline"
              disabled={
                !current ||
                !["Applied", "NeedsReview"].includes(current.body.status)
              }
              onClick={() => {
                if (window.confirm(`Restore backup for patch "${name}"?`))
                  action(
                    () =>
                      api(`/patches/${current!.id}/rollback`, "POST", {
                        confirmed: true,
                      }),
                    "Backup restored",
                  );
              }}
            >
              <RotateCcw size={14} />
              Rollback
            </Button>
          </div>
          {dirty && (
            <p className="amber">
              Unsaved changes: save and run the regression tests for this
              version before deployment.
            </p>
          )}
          {run && (
            <pre className="output-box">
              {run.output}
              {run.error}
            </pre>
          )}
          {current?.body.health_after && (
            <div className="operations-note">
              <TriangleAlert size={16} />
              <div>
                <strong>
                  Post-patch health: {current.body.health_after.state}
                </strong>
                <span>
                  {current.body.health_after.state === "UP"
                    ? "Check passed. Continue watching the official checker."
                    : "Service check failed: inspect logs and use manual rollback."}{" "}
                  · SLA before patch: {current.body.sla_before ?? "UNKNOWN"}
                </span>
              </div>
            </div>
          )}
        </div>
      </Section>
      {current && (
        <Section label="PATCH DISCUSSION">
          <Comments kind="patches" id={current.id} />
        </Section>
      )}
    </>
  );
}

export function AssistantPanel({ context = "" }: { context?: string }) {
  const { data: policy } = useQuery<any>({
    queryKey: ["competition-policy"],
    queryFn: () => api("/competition/policy"),
  });
  const [prompt, setPrompt] = useState(""),
    [response, setResponse] = useState(""),
    [consent, setConsent] = useState(false),
    [pending, setPending] = useState(false);
  if (!policy?.ai_allowed) return null;
  return (
    <details className="options">
      <summary>
        OPTIONAL AI ASSISTANT — suggestions only, secrets and flags redacted
      </summary>
      <div className="form">
        <p>
          Configure an OpenAI-compatible local endpoint in Settings. All
          requests pass through the same scope and rate gate. No generated code
          is executed automatically.
        </p>
        <textarea
          aria-label="AI request"
          rows={3}
          placeholder="Explain this code, suggest a regression test, or analyze the latest error…"
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
        />
        <label className="checkbox">
          <input
            type="checkbox"
            checked={consent}
            onChange={(e) => setConsent(e.target.checked)}
          />
          I approve sending the redacted context to the configured external
          provider, if enabled.
        </label>
        <Button
          disabled={!prompt || pending}
          onClick={() =>
            action(async () => {
              setPending(true);
              try {
                const r = await api("/assistant", "POST", {
                  prompt,
                  context,
                  external_consent: consent,
                });
                setResponse(r.content);
              } finally {
                setPending(false);
              }
            })
          }
        >
          <Code2 size={14} />
          {pending ? "Processing…" : "Ask assistant"}
        </Button>
        {response && <pre className="output-box">{response}</pre>}
      </div>
    </details>
  );
}
