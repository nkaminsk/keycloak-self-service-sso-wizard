import { useEffect, useState } from "react";

export const PAGE_SIZE = 20;

/** Keep page anchors, rather than all previously displayed records. Each search starts a fresh traversal. */
export function useCataloguePage(scope = "") {
  const [input, setInput] = useState("");
  const [state, setState] = useState({ scope, search: "", anchors: [] as string[] });
  const active = state.scope === scope ? state : { scope, search: "", anchors: [] };
  useEffect(() => {
    setInput("");
    setState({ scope, search: "", anchors: [] });
  }, [scope]);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const search = input.trim();
      setState(old => old.scope === scope && old.search !== search ? { scope, search, anchors: [] } : old);
    }, 200);
    return () => window.clearTimeout(timer);
  }, [input, scope]);
  return { input, setInput, search: active.search, after: active.anchors.at(-1), index: active.anchors.length,
    previous: () => setState(old => ({ ...old, anchors: old.anchors.slice(0, -1) })),
    next: (last: string) => setState(old => ({ ...old, anchors: [...old.anchors, last] })),
  };
}

export function CatalogueControls({ page, rows, label, disabled, searchable = true }: {
  page: ReturnType<typeof useCataloguePage>; rows?: { id: string }[]; label: string; disabled?: boolean; searchable?: boolean;
}) {
  return <div className="sso-organization-picker">
    {searchable && <input type="search" className="sso-input" aria-label={`Search ${label}`} placeholder={`Search ${label}`}
      maxLength={255} value={page.input} disabled={disabled} onChange={event => page.setInput(event.target.value)} />}
    {(page.index > 0 || (rows?.length ?? 0) >= PAGE_SIZE) && <div className="sso-actions">
      <button type="button" className="pf-v5-c-button pf-m-secondary" aria-label={`Previous ${label}`} disabled={disabled || !page.index}
        onClick={page.previous}>Previous</button>
      <span>Page {page.index + 1}</span>
      <button type="button" className="pf-v5-c-button pf-m-secondary" aria-label={`Next ${label}`}
        disabled={disabled || rows?.length !== PAGE_SIZE} onClick={() => page.next(rows![rows!.length - 1].id)}>Next</button>
    </div>}
  </div>;
}
