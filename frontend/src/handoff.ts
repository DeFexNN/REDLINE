import type { Doc } from "./api";

let patchDraft: any = null;
let recipeDraft: any = null;
export function sendRecipe(value: any) {
  recipeDraft = value;
  navigate(6);
  requestAnimationFrame(() =>
    window.dispatchEvent(new Event("adcc:recipe-select")),
  );
}
export function takeRecipe() {
  const value = recipeDraft;
  recipeDraft = null;
  return value;
}
export function navigate(page: number, anchor?: string) {
  window.dispatchEvent(
    new CustomEvent("adcc:navigate", { detail: { page, anchor } }),
  );
}
export function openProject(doc: Doc) {
  window.dispatchEvent(new CustomEvent("adcc:open-project", { detail: doc }));
}
export function sendPatch(draft: any) {
  patchDraft = { ...patchDraft, ...draft };
  navigate(6);
  requestAnimationFrame(() =>
    window.dispatchEvent(new Event("adcc:patch-draft")),
  );
}
export function takePatch() {
  const draft = patchDraft;
  patchDraft = null;
  return draft;
}
