import { useEffect, useRef, useState } from "react";
import { Search, X, ArrowUpRight } from "lucide-react";
import type { Asset } from "./data";
import { link, nav } from "./navigation";
export function CommandPalette({ assets }: { assets: Asset[] }) {
  const dialog = useRef<HTMLDialogElement>(null),
    input = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState(""),
    [active, setActive] = useState(0);
  function open() {
    if (document.querySelector("dialog[open]")) return;
    setQuery("");
    setActive(0);
    dialog.current?.showModal();
    input.current?.focus();
  }
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        open();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);
  const entries = [
    ...nav.map(([id, label]) => ({
      id: `page-${id}`,
      title: label,
      detail: "Workspace",
      href: `#${id}`,
    })),
    ...assets.flatMap((a) => [
      {
        id: `asset-${a.asset.id}`,
        title: a.asset.name,
        detail: `Asset · ${a.asset.zone} · ${a.asset.address}`,
        href: link(a.asset.id),
      },
      ...a.plugins.map((p) => ({
        id: `${a.asset.id}-plugin-${p.id}`,
        title: p.id,
        detail: `Plugin · ${a.asset.name}`,
        href: link(a.asset.id, "plugins", { plugin: p.id }),
      })),
      ...a.processes.map((p) => ({
        id: `${a.asset.id}-process-${p.id}`,
        title: p.name,
        detail: `Process · PID ${p.pid ?? "unknown"} · ${a.asset.name}`,
        href: link(a.asset.id, "processes", { process: p.id }),
      })),
    ]),
  ]
    .filter((e) =>
      `${e.title} ${e.detail}`.toLowerCase().includes(query.toLowerCase()),
    )
    .slice(0, 30);
  useEffect(() => {
    if (!dialog.current?.open) return;
    const list = dialog.current.querySelector<HTMLElement>("#command-results");
    const option = list?.children[active] as HTMLElement | undefined;
    if (!list || !option) return;
    const listRect = list.getBoundingClientRect();
    const optionRect = option.getBoundingClientRect();
    if (optionRect.top < listRect.top)
      list.scrollTop += optionRect.top - listRect.top;
    else if (optionRect.bottom > listRect.bottom)
      list.scrollTop += optionRect.bottom - listRect.bottom;
  }, [active]);
  function choose(index: number) {
    const entry = entries[index];
    if (entry) {
      dialog.current?.close();
      location.hash = entry.href;
    }
  }
  return (
    <>
      <button
        className="command-trigger"
        onClick={open}
        aria-label="Search workspace"
      >
        <Search size={14} />
        <span>Search anything</span>
        <kbd>⌘ / Ctrl K</kbd>
      </button>
      <dialog
        ref={dialog}
        className="command-dialog"
        aria-labelledby="command-title"
      >
        <h2 id="command-title" className="sr-only">
          Search workspace
        </h2>
        <div className="command-input">
          <Search size={20} />
          <input
            ref={input}
            role="combobox"
            aria-label="Find assets, processes or plugins"
            aria-controls="command-results"
            aria-expanded="true"
            aria-activedescendant={
              entries[active] ? `command-${active}` : undefined
            }
            placeholder="Find an asset, process, plugin or page…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((v) =>
                  Math.max(0, Math.min(entries.length - 1, v + 1)),
                );
              }
              if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((v) => Math.max(0, v - 1));
              }
              if (e.key === "Enter") {
                e.preventDefault();
                choose(active);
              }
            }}
          />
          <button
            aria-label="Close search"
            onClick={() => dialog.current?.close()}
          >
            <X size={18} />
          </button>
        </div>
        <div
          id="command-results"
          role="listbox"
          aria-label="Search results"
          className="command-results"
        >
          {entries.map((entry, i) => (
            <button
              id={`command-${i}`}
              role="option"
              aria-selected={active === i}
              tabIndex={-1}
              key={entry.id}
              onClick={() => choose(i)}
            >
              <span>
                <b>{entry.title}</b>
                <small>{entry.detail}</small>
              </span>
              <ArrowUpRight size={15} />
            </button>
          ))}
          {!entries.length && (
            <p className="command-empty">
              No results. Try an asset name, plugin name or PID.
            </p>
          )}
        </div>
        <div className="command-footer">
          ↑ ↓ to navigate <span>Enter to open · Esc to close</span>
        </div>
      </dialog>
    </>
  );
}
