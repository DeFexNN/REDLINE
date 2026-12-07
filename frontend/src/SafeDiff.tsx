import { useEffect, useRef } from "react";
import { loader } from "@monaco-editor/react";
import type { editor } from "monaco-editor";

// Detach models before disposing them. This avoids Monaco's disposal race
// when rapidly switching panels or mounting under React StrictMode.
export function SafeDiff({
  original = "",
  modified = "",
  language = "plaintext",
  height = "290px",
  options = {},
}: {
  original?: string;
  modified?: string;
  language?: string;
  height?: string;
  theme?: string;
  options?: editor.IStandaloneDiffEditorConstructionOptions;
}) {
  const container = useRef<HTMLDivElement>(null);
  const state = useRef<{
    editor: editor.IStandaloneDiffEditor;
    original: editor.ITextModel;
    modified: editor.ITextModel;
  } | null>(null);
  const latest = useRef({ original, modified, language, options });
  latest.current = { original, modified, language, options };
  useEffect(() => {
    let active = true;
    loader.init().then((monaco) => {
      if (!active || !container.current) return;
      const value = latest.current;
      const originalModel = monaco.editor.createModel(
        value.original,
        value.language,
      );
      const modifiedModel = monaco.editor.createModel(
        value.modified,
        value.language,
      );
      const diff = monaco.editor.createDiffEditor(container.current, {
        automaticLayout: true,
        theme: "vs-dark",
        readOnly: true,
        ...value.options,
      });
      diff.setModel({ original: originalModel, modified: modifiedModel });
      state.current = {
        editor: diff,
        original: originalModel,
        modified: modifiedModel,
      };
    });
    return () => {
      active = false;
      const current = state.current;
      state.current = null;
      if (current) {
        current.editor.setModel(null);
        current.editor.dispose();
        current.original.dispose();
        current.modified.dispose();
      }
    };
  }, []);
  useEffect(() => {
    const current = state.current;
    if (current) {
      if (current.original.getValue() !== original)
        current.original.setValue(original);
      if (current.modified.getValue() !== modified)
        current.modified.setValue(modified);
      current.editor.updateOptions(options);
    }
  }, [original, modified, options]);
  return <div style={{ height, width: "100%" }} ref={container} />;
}
