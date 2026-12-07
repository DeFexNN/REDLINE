import React from "react";
import { QueryClient, useQuery } from "@tanstack/react-query";
import { api, type Doc } from "./api";
export const qc = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});
export let toastGlobal = (message: string) => {};
export function setToastHandler(handler: (message: string) => void) {
  toastGlobal = handler;
}
export async function action(fn: () => Promise<any>, success?: string) {
  try {
    const result = await fn();
    if (success) toastGlobal(success);
    qc.invalidateQueries();
    return result;
  } catch (e) {
    toastGlobal((e as Error).message);
    return undefined;
  }
}
export function Badge({
  children,
  tone = "muted",
}: {
  children: React.ReactNode;
  tone?: string;
}) {
  return <span className={"badge " + tone}>{children}</span>;
}
export function Button({
  children,
  onClick,
  kind = "",
  disabled = false,
  title,
  type = "button",
}: any) {
  return (
    <button
      type={type}
      title={title}
      className={"btn " + kind}
      onClick={onClick}
      disabled={disabled}
    >
      {children}
    </button>
  );
}
export function Section({ label, children, aside }: any) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h3>{label}</h3>
        {aside}
      </div>
      {children}
    </section>
  );
}
export function Empty({ children }: any) {
  return <div className="empty">{children}</div>;
}
export function useDocs(kind: string) {
  return useQuery<Doc[]>({
    queryKey: ["documents", kind],
    queryFn: () => api("/documents/" + kind),
  });
}
