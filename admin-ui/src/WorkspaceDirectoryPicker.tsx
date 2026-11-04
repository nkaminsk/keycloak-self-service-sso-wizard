import { Alert, Button, Spinner, TextInput } from "@patternfly/react-core";
import { AngleDownIcon } from "@patternfly/react-icons";
import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import { safeAdminError, type WorkspaceApi } from "./api";
import type { WorkspaceOrganization, WorkspacePage, WorkspaceRealm } from "./types";

type Entry = WorkspaceRealm | WorkspaceOrganization;
function label(item: Entry) { return "realm" in item ? item.name || item.alias || "Deleted organization" : item.displayName || item.name; }
function contextLabel(item: Entry, includeRealmName = true) {
  return "realm" in item
    ? `${item.alias ? `Alias: ${item.alias} · ` : ""}Realm name: ${item.realm.name} · ID: ${item.id}`
    : `${includeRealmName ? `Realm name: ${item.name} · ` : ""}ID: ${item.id}`;
}
export function WorkspaceDirectoryPicker({ api, kind, realmId, value, onSelect, label: fieldLabel = kind === "realm" ? "Realm" : "Organization" }: {
  api: WorkspaceApi; kind: "realm" | "organization"; realmId?: string; value?: Entry;
  onSelect: (item: Entry | undefined) => void; label?: string;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const anchor = useRef<HTMLDivElement>(null);
  const [placement, setPlacement] = useState<CSSProperties>();
  const [input, setInput] = useState("");
  const [search, setSearch] = useState("");
  const [first, setFirst] = useState(0);
  const context = JSON.stringify([kind, realmId, search, first]);
  const [result, setResult] = useState<{ api: WorkspaceApi; context: string; page?: WorkspacePage<Entry>; error?: string }>();
  const current = input === search && result?.api === api && result.context === context ? result : undefined;
  useEffect(() => {
    const timer = setTimeout(() => { setSearch(input); setFirst(0); }, 300);
    return () => clearTimeout(timer);
  }, [input]);
  useEffect(() => { setInput(""); setSearch(""); setFirst(0); setOpen(false); setEditing(false); }, [api, realmId]);
  useLayoutEffect(() => {
    if (!open) return;
    const position = () => {
      const rect = anchor.current?.getBoundingClientRect();
      if (!rect) return;
      const below = window.innerHeight - rect.bottom - 12, above = rect.top - 12;
      const upwards = below < 240 && above > below;
      setPlacement({ left: Math.max(8, Math.min(rect.left, window.innerWidth - Math.max(280, rect.width) - 8)),
        width: Math.min(Math.max(280, rect.width), window.innerWidth - 16),
        maxHeight: Math.max(100, Math.min(420, upwards ? above : below)),
        ...(upwards ? { bottom: window.innerHeight - rect.top + 4, top: "auto" } : { top: rect.bottom + 4, bottom: "auto" }) });
    };
    position();
    window.addEventListener("resize", position);
    window.addEventListener("scroll", position, true);
    return () => { window.removeEventListener("resize", position); window.removeEventListener("scroll", position, true); };
  }, [open]);
  useEffect(() => {
    if (!open) return;
    let active = true;
    const request = kind === "realm" ? api.realms({ search, first, max: 20 }) : api.organizations({ realmId, search, first, max: 20 });
    request.then(page => { if (active) setResult({ api, context, page }); })
      .catch(reason => { if (active) setResult({ api, context, error: safeAdminError(reason, `Could not load ${kind} results.`) }); });
    return () => { active = false; };
  }, [api, kind, realmId, search, first, open, context]);
  const changePage = (offset: number) => {
    // A loading page disables its button; keep focus inside the picker so native blur does not close it.
    document.getElementById(id)?.focus();
    setFirst(offset);
  };
  const close = () => { setOpen(false); setEditing(false); setInput(""); };
  const closeAndFocus = () => {
    // Focus first: the input's synchronous focus handler opens the menu.
    document.getElementById(id)?.focus();
    close();
  };
  return <div className="sso-directory" onBlur={event => {
    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) close();
  }} onKeyDownCapture={event => {
    if (event.key === "Escape" && open) {
      event.preventDefault(); event.stopPropagation();
      closeAndFocus();
    }
  }} onKeyDown={event => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const options = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="option"]'));
    if (!options.length) return;
    event.preventDefault();
    const index = options.indexOf(document.activeElement as HTMLButtonElement);
    const next = event.key === "ArrowDown" ? (index + 1) % options.length : (index <= 0 ? options.length - 1 : index - 1);
    options[next].focus();
  }}>
    <label htmlFor={id}>{fieldLabel}</label>
    <div className="sso-directory-input" ref={anchor}>
      <TextInput id={id} role="combobox" aria-label={fieldLabel} aria-expanded={open} aria-controls={`${id}-results`} aria-autocomplete="list"
        aria-describedby={value ? `${id}-selected` : undefined}
        autoComplete="off" placeholder={kind === "realm" ? "Search realms by name or ID…" : "Search organizations by name or ID…"}
        value={editing ? input : value ? label(value) : ""}
        onFocus={event => { setOpen(true); event.currentTarget.select(); }} onClick={event => { setOpen(true); if (!editing) event.currentTarget.select(); }}
        onChange={(_, text) => { setInput(text); setEditing(true); setOpen(true); }} />
      {value && <Button variant="plain" aria-label={`Clear ${fieldLabel.toLowerCase()}`} onClick={() => { onSelect(undefined); setInput(""); setEditing(false); }}>×</Button>}
      <Button variant="plain" className="sso-directory-toggle" aria-label={`${open ? "Hide" : "Show"} ${fieldLabel.toLowerCase()} choices`}
        aria-expanded={open} aria-controls={`${id}-results`} onClick={() => { if (open) close(); else setOpen(true); }}><AngleDownIcon aria-hidden="true" /></Button>
    </div>
    {value && <small id={`${id}-selected`} className="sso-directory-selected">{contextLabel(value)}</small>}
    {open && <div className="sso-directory-results" style={placement}>
      {!current && <div className="sso-directory-state" role="status"><Spinner size="sm" aria-label={`Loading ${kind} results`} /><span>Loading {kind}s…</span></div>}
      {current?.error && <Alert variant="danger" isInline title={current.error} />}
      <div id={`${id}-results`} role="listbox" aria-label={`${fieldLabel} results`}>
        {current?.page?.items.map(item => <button key={item.id} type="button" role="option" aria-selected={value?.id === item.id}
          onClick={() => { closeAndFocus(); onSelect(item); }}>
          <span className="sso-context-label">{"realm" in item ? "Name: " : item.displayName ? "Display name: " : "Realm name: "}</span><strong>{label(item)}</strong><small>{contextLabel(item, "realm" in item || !!item.displayName)}</small>
        </button>)}
        {current?.page?.items.length === 0 && <p className="sso-directory-state">No matching {kind}s.</p>}
      </div>
      {current?.page && current.page.total > 0 && <div className="sso-directory-count">{first + 1}–{Math.min(first + current.page.items.length, current.page.total)} of {current.page.total} {kind}s</div>}
      <div className="sso-directory-pages">
        <Button variant="link" aria-label={`Previous ${kind} results`} isDisabled={!current?.page || first === 0} onClick={() => changePage(Math.max(0, first - 20))}>Previous</Button>
        <Button variant="link" aria-label={`Next ${kind} results`} isDisabled={!current?.page || first + 20 >= current.page.total} onClick={() => changePage(first + 20)}>Next</Button>
        <Button variant="link" onClick={closeAndFocus}>Close</Button>
      </div>
    </div>}
  </div>;
}
