import { useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, Plus, Save, Upload } from "lucide-react";
import { api, type Doc } from "./api";
import { action, Badge, Button, Section, useDocs } from "./ui";
import { Comments } from "./OperatorPanels";

export function NoteExtras({
  id,
  loadVersion,
}: {
  id: number;
  loadVersion: (body: any) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const { data: files = [] } = useQuery<any[]>({
    queryKey: ["attachments", id],
    queryFn: () => api(`/notes/${id}/attachments`),
  });
  const { data: versions = [] } = useQuery<any[]>({
    queryKey: ["versions", id],
    queryFn: () => api("/versions/" + id),
  });
  return (
    <>
      <details className="options">
        <summary>NOTE HISTORY / ATTACHMENTS</summary>
        <div className="toolbar inside">
          <Button onClick={() => input.current?.click()}>
            <Upload size={14} />
            Attach local file
          </Button>
          <input
            ref={input}
            hidden
            type="file"
            accept=".txt,.md,.json,.log,.csv,.png,.jpg,.jpeg,.pdf"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file)
                action(async () => {
                  if (file.size > 5242880)
                    throw new Error("Attachment exceeds 5 MiB");
                  const body = new FormData();
                  body.append("file", file);
                  const r = await fetch(`/api/notes/${id}/attachments`, {
                    method: "POST",
                    headers: { "X-Center-Request": "1" },
                    body,
                  });
                  const data = await r.json();
                  if (!r.ok) throw new Error(data.detail);
                }, "Encrypted attachment saved");
            }}
          />
          {files.map((f) => (
            <a className="btn" key={f.id} href={"/api/attachments/" + f.id}>
              <Download size={12} />
              {f.name} ({f.size} B)
            </a>
          ))}
        </div>
        {versions.map((v) => (
          <div className="version" key={v.id}>
            <span>
              Revision {v.revision} / {v.author} /{" "}
              {new Date(v.created * 1000).toLocaleString()}
            </span>
            <Button onClick={() => loadVersion(v.body)}>Load as draft</Button>
          </div>
        ))}
      </details>
      <Comments kind="notes" id={id} />
    </>
  );
}
export function RoleManager() {
  const { data: roles = [] } = useDocs("roles");
  const [name, setName] = useState(""),
    [permissions, setPermissions] = useState("read, notes");
  return (
    <Section label="CUSTOM ROLES">
      <form
        className="inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          action(
            () =>
              api("/documents/roles", "POST", {
                name,
                body: {
                  permissions: permissions
                    .split(",")
                    .map((p) => p.trim())
                    .filter(Boolean),
                },
              }),
            "Custom role created",
          );
        }}
      >
        <label>
          Role name
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          Permissions (comma separated)
          <input
            required
            value={permissions}
            onChange={(e) => setPermissions(e.target.value)}
          />
        </label>
        <Button kind="primary" type="submit">
          <Plus size={14} />
          Create role
        </Button>
      </form>
      <div className="form">
        <p className="muted">
          Available: read, scripts, workflows, flags, services, traffic,
          patches, notes, tasks, settings. Built-in roles cannot be overridden.
        </p>
        {roles.map((r) => (
          <div className="inline" key={r.id}>
            <strong>{r.name}</strong>
            <span className="mono dim">{r.body.permissions.join(" / ")}</span>
          </div>
        ))}
      </div>
    </Section>
  );
}
export function SSHKeyVault() {
  const [name, setName] = useState(""),
    [key, setKey] = useState("");
  return (
    <details className="options">
      <summary>
        OWN-MACHINE SSH KEY VAULT — separate from HTTP API tokens
      </summary>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          action(async () => {
            await api("/ssh-keys", "POST", { name, private_key: key });
            setKey("");
          }, "SSH key encrypted and stored");
        }}
      >
        <label>
          Key reference name
          <input
            required
            pattern="[a-zA-Z0-9_-]{1,80}"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          SSH private key (used only to authenticate to your explicitly scoped
          machine)
          <textarea
            rows={4}
            value={key}
            onChange={(e) => setKey(e.target.value)}
            spellCheck={false}
          />
        </label>
        <Button type="submit" kind="primary">
          <Save size={14} />
          Store own-machine SSH credential
        </Button>
        <p className="muted">
          The private key is not sent as an HTTP API token, to an LLM, or into
          script workers. Pin the public SSH host key in the service
          configuration before connecting.
        </p>
      </form>
    </details>
  );
}
