import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";

/** Supplemental help stays available to pointer, keyboard and touch users. */
export function ContextHelp({ label, children }: { label: string; children: ReactNode }) {
  const id = useId();
  const host = useRef<HTMLSpanElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const content = useRef<HTMLSpanElement>(null);
  const [placement, setPlacement] = useState({ left: 16, top: 0, width: 320 });
  const [open, setOpen] = useState(false);
  const [pinned, setPinned] = useState(false);
  useEffect(() => {
    if (!open) return;
    const dismiss = (event: PointerEvent) => {
      if (!host.current?.contains(event.target as Node)) { setOpen(false); setPinned(false); }
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") { event.stopPropagation(); setOpen(false); setPinned(false); }
    };
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("keydown", escape, true);
    return () => { document.removeEventListener("pointerdown", dismiss); document.removeEventListener("keydown", escape, true); };
  }, [open]);
  useLayoutEffect(() => {
    if (!open) return;
    const position = () => {
      const rect = button.current?.getBoundingClientRect();
      if (!rect) return;
      const width = Math.min(320, window.innerWidth - 32);
      const height = content.current?.getBoundingClientRect().height ?? 0;
      setPlacement({ width, left: Math.max(16, Math.min(rect.left, window.innerWidth - width - 16)),
        top: rect.bottom + height + 6 <= window.innerHeight ? rect.bottom + 6 : Math.max(16, rect.top - height - 6) });
    };
    position();
    window.addEventListener("resize", position);
    window.addEventListener("scroll", position, true);
    return () => { window.removeEventListener("resize", position); window.removeEventListener("scroll", position, true); };
  }, [open]);
  return <span ref={host} className="sso-help" onMouseEnter={() => setOpen(true)}
    onMouseLeave={() => { if (!pinned && document.activeElement !== button.current) setOpen(false); }}
    onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) { setOpen(false); setPinned(false); } }}>
    <button ref={button} type="button" className="sso-help-button" aria-label={`About ${label}`} aria-expanded={open}
      aria-describedby={open ? id : undefined} onFocus={() => setOpen(true)}
      onClick={() => { setPinned(!pinned); setOpen(!pinned); }}><span aria-hidden="true">i</span></button>
    {open && <span ref={content} id={id} role="tooltip" className="sso-help-content" style={placement}>{children}</span>}
  </span>;
}
