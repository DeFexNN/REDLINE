import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import Editor from "@monaco-editor/react";
import { SafeDiff as DiffEditor } from "./SafeDiff";
import { Terminal } from "@xterm/xterm";
import {
  CheckCheck,
  Clock3,
  Code2,
  Download,
  FileCode,
  GitCommitHorizontal,
  Plus,
  Play,
  RotateCcw,
  Save,
  Square,
  TerminalSquare,
  Upload,
  X,
} from "lucide-react";
import { api, download, type Doc } from "./api";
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
import { AssistantPanel } from "./OperatorPanels";
import { GrepHelper } from "./GrepHelper";
import {
  ContextHelp,
  Pairs,
  QuickCampaign,
  RunDiagnostics,
} from "./OperatorTools";

const filenames: any = {
  python: "main.py",
  bash: "main.sh",
  javascript: "main.js",
  go: "main.go",
};
const samples: any = {
  python: 'import json\n\nprint(json.dumps({"status": "ok"}))\n',
  bash: '#!/bin/bash\nset -euo pipefail\nprintf \'{"status":"ok"}\\n\'\n',
  javascript: 'console.log(JSON.stringify({status: "ok"}));\n',
  go: 'package main\n\nimport "fmt"\n\nfunc main() {\n    fmt.Println(`{"status":"ok"}`)\n}\n',
};
const initialOptions = {
  timeout: 30,
  memory_mb: 256,
  cpus: 0.5,
  args: [],
  env: {},
  secrets: {},
  network_enabled: false,
};
type Draft = {
  id: number | null;
  name: string;
  revision: number;
  language: string;
  files: Record<string, string>;
  entrypoint: string;
  tabs: string[];
  active: string;
  extra: Record<string, unknown>;
};
function fresh(language = "python"): Draft {
  const file = filenames[language];
  return {
    id: null,
    name: "",
    revision: 1,
    language,
    files: { [file]: samples[language] },
    entrypoint: file,
    tabs: [file],
    active: file,
    extra: {},
  };
}
const draftKey = "adcc.studio.draft";
function stored() {
  try {
    return JSON.parse(sessionStorage.getItem(draftKey) || "null") || fresh();
  } catch {
    return fresh();
  }
}
export function ScriptStudio({
  data,
  socket,
  compact = false,
  initialProject,
}: any) {
  const { data: projects = [] } = useDocs("scripts");
  const [draft, setDraft] = useState<Draft>(stored),
    [options, setOptions] = useState(JSON.stringify(initialOptions, null, 2)),
    [runId, setRunId] = useState<number | null>(null),
    [versions, setVersions] = useState<any[] | null>(null),
    [fileName, setFileName] = useState(""),
    [savedContent, setSavedContent] = useState(
      () => sessionStorage.getItem(draftKey + ".saved") || "",
    );
  const termRef = useRef<HTMLDivElement>(null),
    term = useRef<Terminal | null>(null),
    importRef = useRef<HTMLInputElement>(null);
  const recent = data.runs.filter((r: any) => r.document_id === draft.id);
  const currentId = runId || recent[0]?.id;
  const { data: detail } = useQuery<any>({
    queryKey: ["run", currentId],
    queryFn: () => api("/runs/" + currentId),
    enabled: !!currentId,
    refetchInterval: 1000,
  });
  const current = detail || recent[0];
  const inputRun = useRef<number | null>(null);
  inputRun.current = current?.status === "Running" ? current.id : null;
  const [terminalInput, setTerminalInput] = useState("");
  const macro: any = draft.extra?.stdin_macro || {
    enabled: false,
    steps: [],
    close_after: true,
  };
  function updateMacro(patch: any) {
    setDraft((d) => ({
      ...d,
      extra: { ...d.extra, stdin_macro: { ...macro, ...patch } },
    }));
  }
  useEffect(() => {
    if (initialProject && initialProject.id !== draft.id) open(initialProject);
  }, [initialProject?.id]);
  const [grepSample, setGrepSample] = useState<{
    text: string;
    id: number;
  } | null>(null);
  useEffect(() => {
    sessionStorage.setItem(draftKey, JSON.stringify(draft));
  }, [draft]);
  useEffect(() => {
    sessionStorage.setItem(draftKey + ".saved", savedContent);
  }, [savedContent]);
  useEffect(() => {
    if (!termRef.current) return;
    const t = new Terminal({
      theme: { background: "#0a0b0d", foreground: "#aeb4bd" },
      fontSize: 12,
      fontFamily: "monospace",
      rows: 11,
      cols: 120,
      convertEol: true,
      disableStdin: true,
    });
    t.open(termRef.current);
    term.current = t;
    return () => t.dispose();
  }, []);
  useEffect(() => {
    term.current?.reset();
    term.current?.write(
      current
        ? `RUN #${current.id} / ${current.status}\n\n${current.output}${current.error ? "\nSTDERR\n" + current.error : ""}`
        : "Save a project and run it in the isolated worker.",
    );
  }, [current]);
  useEffect(() => {
    if (!draft.id) return;
    const fn = () =>
      socket.current?.readyState === 1 &&
      socket.current.send(JSON.stringify({ editing: draft.id }));
    fn();
    const interval = setInterval(fn, 5000);
    return () => clearInterval(interval);
  }, [draft.id, socket]);
  function body() {
    return {
      ...draft.extra,
      language: draft.language,
      entrypoint: draft.entrypoint,
      files: draft.files,
    };
  }
  function open(project: Doc) {
    if (
      draft.name &&
      JSON.stringify(body()) !== savedContent &&
      !window.confirm(
        "Open another project? Your current draft is saved in this browser session until replaced. Unsaved changes will be replaced.",
      )
    )
      return;
    const lang = project.body.language;
    const entry = project.body.entrypoint || filenames[lang];
    const files = project.body.files || { [entry]: project.body.code || "" };
    const {
      language: _language,
      entrypoint: _entrypoint,
      files: _files,
      code: _code,
      ...extra
    } = project.body;
    const next = {
      id: project.id,
      name: project.name,
      revision: project.revision,
      language: lang,
      entrypoint: entry,
      files,
      tabs: [entry],
      active: entry,
      extra,
    };
    setDraft(next);
    setSavedContent(
      JSON.stringify({ ...extra, language: lang, entrypoint: entry, files }),
    );
    setRunId(null);
    setVersions(null);
  }
  async function save(extractor?: string) {
    if (!draft.name.trim()) throw new Error("Give this project a name");
    const b = {
      ...body(),
      ...(extractor !== undefined ? { flag_extractor: extractor } : {}),
    };
    const result = await api<Doc>(
      "/documents/scripts" + (draft.id ? "/" + draft.id : ""),
      draft.id ? "PUT" : "POST",
      { name: draft.name, revision: draft.revision, body: b },
    );
    setDraft((d) => ({
      ...d,
      id: result.id,
      revision: result.revision,
      extra: {
        ...d.extra,
        ...(extractor !== undefined ? { flag_extractor: extractor } : {}),
      },
    }));
    setSavedContent(JSON.stringify(b));
    qc.invalidateQueries();
    return result;
  }
  async function run(dry_run = false, restart = false) {
    return action(
      async () => {
        if (restart && currentId)
          await api("/runs/" + currentId + "/stop", "POST");
        const project = await save();
        const opts = JSON.parse(options);
        const result = await api("/scripts/" + project.id + "/run", "POST", {
          ...opts,
          dry_run,
        });
        setRunId(result.id);
      },
      dry_run ? "Syntax validation queued" : "Isolated execution queued",
    );
  }
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key === "s") {
        event.preventDefault();
        action(() => save(), "Project version saved");
      }
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        run();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  });
  useEffect(() => {
    const handler = (e: Event) => open((e as CustomEvent<Doc>).detail);
    window.addEventListener("adcc:open-project", handler);
    return () => window.removeEventListener("adcc:open-project", handler);
  });
  let quickOptions: any = {};
  try {
    quickOptions = JSON.parse(options);
  } catch {}
  function option(key: string, value: any) {
    setOptions(JSON.stringify({ ...quickOptions, [key]: value }, null, 2));
  }
  function editCode(code: string) {
    setDraft((d) => ({ ...d, files: { ...d.files, [d.active]: code } }));
  }
  function addFile() {
    if (
      !/^[a-zA-Z0-9_][a-zA-Z0-9_.\/-]*$/.test(fileName) ||
      fileName.includes("..") ||
      fileName.includes("//") ||
      Object.keys(draft.files).includes(fileName)
    ) {
      toastGlobal(
        "Choose a new relative path without traversal, e.g. tests/check.py",
      );
      return;
    }
    setDraft((d) => ({
      ...d,
      files: { ...d.files, [fileName]: "" },
      tabs: [...d.tabs, fileName],
      active: fileName,
    }));
    setFileName("");
  }
  return (
    <>
      <div className={"toolbar" + (compact ? " compact-controls" : "")}>
        <Button kind="primary" disabled={!draft.name} onClick={() => run()}>
          <Play size={13} />
          Run <kbd>Ctrl ↵</kbd>
        </Button>
        <Button disabled={!draft.name} onClick={() => run(true)}>
          <CheckCheck size={14} />
          Dry-run
        </Button>
        <Button
          disabled={!current || !["Running", "Queued"].includes(current.status)}
          onClick={() =>
            action(
              () => api("/runs/" + currentId + "/stop", "POST"),
              "Stop completed",
            )
          }
        >
          <Square size={12} />
          Stop
        </Button>
        <Button disabled={!draft.name} onClick={() => run(false, true)}>
          <RotateCcw size={14} />
          Restart
        </Button>
        <Button
          onClick={() =>
            action(async () => {
              const response = await api("/competition/sdk/" + draft.language);
              setDraft((d) => ({
                ...d,
                files: {
                  ...d.files,
                  ...response.files,
                  ...(d.language === "javascript"
                    ? { "package.json": '{"type":"module"}' }
                    : {}),
                },
              }));
            }, "Scoped SDK added to project")
          }
        >
          <Download size={14} />
          Add SDK
        </Button>
        <Button
          disabled={!draft.name}
          onClick={() => action(() => save(), "Version saved")}
        >
          <Save size={14} />
          Save <kbd>Ctrl S</kbd>
        </Button>
        <Button
          disabled={!draft.id}
          onClick={() =>
            action(
              () => api("/git/" + draft.id, "POST"),
              "Committed to the local Git repository",
            )
          }
        >
          <GitCommitHorizontal size={14} />
          Commit
        </Button>
        <Button
          disabled={!draft.id}
          onClick={() =>
            action(async () => setVersions(await api("/versions/" + draft.id)))
          }
        >
          <Clock3 size={14} />
          Versions
        </Button>
        <div className="spacer" />
        <Button
          onClick={() =>
            action(async () =>
              download("scripts.adcc.json", await api("/export/scripts")),
            )
          }
        >
          <Download size={14} />
          Export
        </Button>
        <Button onClick={() => importRef.current?.click()}>
          <Upload size={14} />
          Import
        </Button>
        <input
          ref={importRef}
          type="file"
          hidden
          accept=".json"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f)
              action(async () => {
                if (f.size > 1048576) throw new Error("Import limit: 1 MiB");
                return api(
                  "/import/scripts",
                  "POST",
                  JSON.parse(await f.text()),
                );
              }, "Projects imported");
          }}
        />
      </div>
      {compact && (
        <details className="options">
          <summary>
            Переглянути підготовлений код · {draft.name || "Новий проєкт"}
          </summary>
          <pre className="output-box">{JSON.stringify(body(), null, 2)}</pre>
        </details>
      )}
      <div className={"studio" + (compact ? " compact-studio" : "")}>
        <aside className="file-tree">
          <div className="panel-head">
            <h3>PROJECTS</h3>
            <button
              title="New project"
              onClick={() => {
                if (
                  !draft.name ||
                  window.confirm(
                    "Create a new project and replace the current editor draft?",
                  )
                ) {
                  setDraft(fresh());
                  setSavedContent("");
                }
              }}
            >
              <Plus size={16} />
            </button>
          </div>
          <div className="project-select">
            <select
              aria-label="Project selector"
              value={draft.id || ""}
              onChange={(e) => {
                const p = projects.find((p) => p.id === +e.target.value);
                if (p) open(p);
              }}
            >
              <option value="">Unsaved project</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div className="tree-root">
            /workspace / {draft.name || "new-project"}
          </div>
          {Object.keys(draft.files).map((file) => (
            <button
              key={file}
              className={"file " + (file === draft.active ? "active" : "")}
              onClick={() =>
                setDraft((d) => ({
                  ...d,
                  active: file,
                  tabs: d.tabs.includes(file) ? d.tabs : [...d.tabs, file],
                }))
              }
            >
              <FileCode size={13} />
              {file}
              {file === draft.entrypoint && <span className="dim"> ↵</span>}
            </button>
          ))}
          <form
            className="new-file"
            onSubmit={(e) => {
              e.preventDefault();
              addFile();
            }}
          >
            <input
              aria-label="New file path"
              placeholder="helper.py"
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
            />
            <button type="submit" title="Add file">
              <Plus size={14} />
            </button>
          </form>
          <div className="sandbox-note">
            <ShieldIcon />
            <strong>OFFLINE WORKER</strong>
            <p>
              No host filesystem · network disabled by default
              <br />
              CPU / RAM / PIDs / output caps
              <br />
              Optional SDK gateway: one scoped target, bounded requests.
            </p>
          </div>
        </aside>
        <div className="editor-area">
          <div className="editor-tabs">
            {draft.tabs.map((file) => (
              <button
                key={file}
                className={file === draft.active ? "active" : ""}
                onClick={() => setDraft((d) => ({ ...d, active: file }))}
              >
                <Code2 size={13} />
                {file}
                <span
                  onClick={(e) => {
                    e.stopPropagation();
                    setDraft((d) => {
                      const tabs = d.tabs.filter((f) => f !== file);
                      return {
                        ...d,
                        tabs,
                        active:
                          d.active === file
                            ? tabs[0] || d.entrypoint
                            : d.active,
                      };
                    });
                  }}
                >
                  ×
                </span>
              </button>
            ))}
          </div>
          <div className="editor-meta">
            <input
              aria-label="Project name"
              placeholder="Project name"
              value={draft.name}
              onChange={(e) =>
                setDraft((d) => ({ ...d, name: e.target.value }))
              }
            />
            <select
              aria-label="Project language"
              value={draft.language}
              onChange={(e) => {
                const language = e.target.value;
                if (
                  Object.keys(draft.files).length === 1 &&
                  (!draft.name ||
                    window.confirm(
                      "Replace the single source file with a template for " +
                        language +
                        "?",
                    ))
                ) {
                  setDraft((d) => ({
                    ...fresh(language),
                    id: d.id,
                    name: d.name,
                    revision: d.revision,
                  }));
                } else setDraft((d) => ({ ...d, language }));
                setOptions(
                  JSON.stringify(
                    {
                      ...initialOptions,
                      ...(language === "go"
                        ? { memory_mb: 512, cpus: 1, timeout: 120 }
                        : {}),
                    },
                    null,
                    2,
                  ),
                );
              }}
            >
              {Object.keys(samples).map((l) => (
                <option key={l}>{l}</option>
              ))}
            </select>
            <select
              aria-label="Entrypoint"
              title="Entrypoint"
              value={draft.entrypoint}
              onChange={(e) =>
                setDraft((d) => ({ ...d, entrypoint: e.target.value }))
              }
            >
              {Object.keys(draft.files).map((f) => (
                <option key={f}>{f}</option>
              ))}
            </select>
            <span className="mono dim">
              REV {draft.revision}
              {JSON.stringify(body()) !== savedContent ? " · UNSAVED" : ""}
            </span>
          </div>
          {!compact && (
            <Editor
              path={draft.active}
              height="390px"
              theme="vs-dark"
              language={
                draft.active.endsWith(".json")
                  ? "json"
                  : draft.active.endsWith(".md")
                    ? "markdown"
                    : draft.active.endsWith(".sh")
                      ? "shell"
                      : draft.language
              }
              value={draft.files[draft.active] || ""}
              onChange={(v) => editCode(v || "")}
              options={{
                minimap: { enabled: false },
                fontSize: 13,
                automaticLayout: true,
                scrollBeyondLastLine: false,
                padding: { top: 15 },
              }}
            />
          )}
          <div className="terminal-head">
            <TerminalSquare size={13} />
            <b>EXECUTION TERMINAL</b>
            <span className="dim">STDOUT / STDERR · NO HOST SHELL</span>
            <div className="spacer" />
            <Button
              disabled={!current?.output}
              onClick={() =>
                action(async () => {
                  const selected = term.current?.getSelection() || "";
                  const original = await api<{
                    captured: boolean;
                    output: string;
                  }>(`/grep-helper/runs/${current.id}/stdout`);
                  setGrepSample({
                    text:
                      selected && !selected.includes("[FLAG")
                        ? selected
                        : original.captured
                          ? original.output
                          : current.output,
                    id: Date.now(),
                  });
                  document
                    .getElementById("grep-helper")
                    ?.scrollIntoView({ behavior: "smooth", block: "start" });
                })
              }
            >
              Stdout → Grep helper
            </Button>
            {current && (
              <Badge tone={current.status === "Succeeded" ? "green" : "amber"}>
                {current.status}
              </Badge>
            )}
          </div>
          <div ref={termRef} className="terminal-output" />
        </div>
      </div>
      <form
        className="terminal-input"
        onSubmit={(e) => {
          e.preventDefault();
          if (inputRun.current)
            action(async () => {
              await api("/runs/" + inputRun.current + "/input", "POST", {
                data: terminalInput + "\n",
              });
              setTerminalInput("");
            });
        }}
      >
        <label>
          Команда / ввід для запущеного PoC
          <input
            aria-label="Sandbox process input"
            value={terminalInput}
            onChange={(e) => setTerminalInput(e.target.value)}
            placeholder="cat flag.txt"
          />
        </label>
        <Button type="submit" disabled={!inputRun.current}>
          Send line
        </Button>
        <Button
          disabled={!terminalInput.trim() || macro.steps.length >= 16}
          onClick={() => {
            updateMacro({
              enabled: true,
              steps: [
                ...macro.steps,
                {
                  data: terminalInput,
                  wait_for: "",
                  timeout: 10,
                  delay_ms: 200,
                },
              ],
            });
            toastGlobal("Команду додано в macro; збережи проєкт");
          }}
        >
          Запам'ятати команду
        </Button>
      </form>
      <details className="options">
        <summary>
          STDIN MACRO · {macro.enabled ? "Увімкнено" : "Вимкнено"} ·{" "}
          {macro.steps.length} крок(ів)
        </summary>
        <div className="form operator-tools">
          <label className="checkbox">
            <input
              aria-label="Enable stdin macro"
              type="checkbox"
              disabled={!macro.steps.length}
              checked={!!macro.enabled}
              onChange={(e) => updateMacro({ enabled: e.target.checked })}
            />{" "}
            Відтворювати команди в наступних запусках
          </label>
          {macro.steps.map((step: any, i: number) => (
            <div className="flow-step" key={i}>
              <label>
                Команда {i + 1}
                <input
                  aria-label={`Macro command ${i + 1}`}
                  value={step.data}
                  onChange={(e) =>
                    updateMacro({
                      steps: macro.steps.map((s: any, n: number) =>
                        n === i ? { ...s, data: e.target.value } : s,
                      ),
                    })
                  }
                />
              </label>
              <div className="setup-grid">
                <label>
                  Чекати literal prompt (необов'язково)
                  <input
                    aria-label={`Macro prompt ${i + 1}`}
                    value={step.wait_for}
                    onChange={(e) =>
                      updateMacro({
                        steps: macro.steps.map((s: any, n: number) =>
                          n === i ? { ...s, wait_for: e.target.value } : s,
                        ),
                      })
                    }
                  />
                </label>
                <label>
                  Очікування, s
                  <input
                    type="number"
                    min={1}
                    max={30}
                    value={step.timeout}
                    onChange={(e) =>
                      updateMacro({
                        steps: macro.steps.map((s: any, n: number) =>
                          n === i ? { ...s, timeout: +e.target.value } : s,
                        ),
                      })
                    }
                  />
                </label>
              </div>
              <Button
                onClick={() =>
                  updateMacro({
                    steps: macro.steps.filter((_: any, n: number) => n !== i),
                    enabled: macro.steps.length > 1 ? macro.enabled : false,
                  })
                }
              >
                Видалити команду
              </Button>
            </div>
          ))}
          <label className="checkbox">
            <input
              aria-label="Close stdin after macro"
              type="checkbox"
              checked={macro.close_after !== false}
              onChange={(e) => updateMacro({ close_after: e.target.checked })}
            />{" "}
            Закрити stdin після останньої команди
          </label>
          <Button
            disabled={!draft.name}
            onClick={() => action(() => save(), "Проєкт із macro збережено")}
          >
            Зберегти macro у проєкті
          </Button>
          <Pairs
            label="Macro ENV → vault name"
            value={
              (draft.extra?.secret_bindings || {}) as Record<string, string>
            }
            onChange={(value) =>
              setDraft((d) => ({
                ...d,
                extra: { ...d.extra, secret_bindings: value },
              }))
            }
          />
          <ContextHelp topic="macro" />
        </div>
      </details>
      <p className="setup-help">
        Якщо PoC підтримує інтерактивний shell, введи команду й натисни Send
        line. Рядок передається у stdin поточного процесу; PoC має пересилати
        його у свою shell-сесію й друкувати відповідь.
      </p>
      <div className="toolbar run-quick-options">
        <label className="checkbox">
          <input
            type="checkbox"
            aria-label="Scoped network"
            checked={
              !!draft.extra.prepared_target_id || !!quickOptions.network_enabled
            }
            disabled={!!draft.extra.prepared_target_id}
            onChange={(e) => option("network_enabled", e.target.checked)}
          />
          {draft.extra.prepared_target_id
            ? "Доступ до вибраного сервісу ввімкнено"
            : "Scoped network / тільки дозволена ціль"}
        </label>
        <label>
          Timeout, s
          <input
            aria-label="Run timeout"
            type="number"
            min={1}
            max={120}
            value={quickOptions.timeout || 30}
            onChange={(e) => option("timeout", +e.target.value)}
          />
        </label>
        <label>
          RAM, MiB
          <input
            aria-label="Run memory"
            type="number"
            min={32}
            max={512}
            value={quickOptions.memory_mb || 256}
            onChange={(e) => option("memory_mb", +e.target.value)}
          />
        </label>
      </div>
      <GrepHelper
        sample={grepSample}
        output={current?.output || ""}
        runId={current?.id}
        scriptName={draft.name}
        extractor={String(draft.extra?.flag_extractor || "")}
        onApply={(pattern) => save(pattern)}
      />
      <RunDiagnostics runId={current?.id} />
      {current && <QuickCampaign runId={current.id} />}
      <details className="options">
        <summary>
          RUN CONFIGURATION — args, environment, secret references, timeout, CPU
          and memory limits
        </summary>
        <textarea
          aria-label="Run configuration"
          value={options}
          onChange={(e) => setOptions(e.target.value)}
          rows={10}
        />
        <p>
          Secret references resolve on the server. Dry-run parses source without
          executing it. External CLI tools and dependencies must be preinstalled
          in a trusted worker image. Network-enabled host execution is not
          available.
        </p>
      </details>
      {versions && (
        <Section
          label="PROJECT VERSION HISTORY"
          aside={
            <Button onClick={() => setVersions(null)}>
              <X size={13} />
              Close
            </Button>
          }
        >
          {versions.map((v) => (
            <div className="version" key={v.id}>
              <span>
                Revision {v.revision} · {v.author}
              </span>
              <Button
                onClick={() => {
                  const files = v.body.files || {
                    [filenames[v.body.language]]: v.body.code,
                  };
                  const entry = v.body.entrypoint || Object.keys(files)[0];
                  setDraft((d) => ({
                    ...d,
                    language: v.body.language,
                    files,
                    entrypoint: entry,
                    active: entry,
                    tabs: [entry],
                    extra: Object.fromEntries(
                      Object.entries(v.body).filter(
                        ([key]) =>
                          !["language", "entrypoint", "files", "code"].includes(
                            key,
                          ),
                      ),
                    ),
                  }));
                }}
              >
                Load as draft
              </Button>
            </div>
          ))}
          {versions[1] && (
            <DiffEditor
              height="280px"
              theme="vs-dark"
              language={draft.language}
              original={
                versions[1].body.files?.[draft.active] ||
                versions[1].body.code ||
                ""
              }
              modified={draft.files[draft.active] || ""}
              options={{ readOnly: true }}
            />
          )}
        </Section>
      )}
      <Section label="EXECUTION HISTORY">
        <div className="run-list">
          {recent.map((r: any) => (
            <div key={r.id}>
              <button className="text-btn" onClick={() => setRunId(r.id)}>
                #{r.id}
              </button>
              <span>{new Date(r.started * 1000).toLocaleTimeString()}</span>
              <Badge tone={r.status === "Succeeded" ? "green" : "muted"}>
                {r.status}
              </Badge>
              <span className="mono dim">exit {r.exit_code ?? "—"}</span>
            </div>
          ))}
          {!recent.length && <Empty>No runs for this project.</Empty>}
        </div>
      </Section>
      <AssistantPanel
        context={draft.files[draft.active] + "\n" + (current?.error || "")}
      />
    </>
  );
}
function ShieldIcon() {
  return <CheckCheck size={16} />;
}
