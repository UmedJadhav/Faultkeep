import {
  Children,
  Fragment,
  forwardRef,
  isValidElement,
  useEffect,
  useId,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { ReactNode, KeyboardEvent } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";
import "./controls.css";

type Option = { value: string; label: string; disabled: boolean };
function text(node: ReactNode): string {
  return Children.toArray(node)
    .map((child) =>
      isValidElement<{ children?: ReactNode }>(child)
        ? text(child.props.children)
        : String(child),
    )
    .join("");
}
function optionsFrom(children: ReactNode): Option[] {
  return Children.toArray(children).flatMap((child) => {
    if (
      !isValidElement<{
        children?: ReactNode;
        value?: string | number;
        disabled?: boolean;
      }>(child)
    )
      return [];
    if (child.type === Fragment) return optionsFrom(child.props.children);
    if (child.type !== "option") return [];
    const label = text(child.props.children);
    return [
      {
        value: String(child.props.value ?? label),
        label,
        disabled: !!child.props.disabled,
      },
    ];
  });
}
type Props = {
  value: string | number;
  onChange: (event: { target: { value: string } }) => void;
  children: ReactNode;
  disabled?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  id?: string;
};

/** Select-only combobox. DOM focus stays on the trigger; active option is announced. */
export const Select = forwardRef<HTMLButtonElement, Props>(function Select(
  { value, onChange, children, disabled, id, ...label },
  forwardedRef,
) {
  const uid = useId(),
    listId = `${uid}-options`,
    triggerId = id ?? `${uid}-trigger`;
  const trigger = useRef<HTMLButtonElement>(null),
    menu = useRef<HTMLDivElement>(null);
  useImperativeHandle(forwardedRef, () => trigger.current!, []);
  const options = useMemo(() => optionsFrom(children), [children]);
  const selected = options.findIndex((o) => o.value === String(value));
  const [open, setOpen] = useState(false),
    [active, setActive] = useState(0);
  const [position, setPosition] = useState({
    left: 0,
    top: 0,
    width: 220,
    maxHeight: 280,
  });
  const search = useRef({ text: "", at: 0 });
  const activeValue = useRef<string | null>(null);
  function activate(index: number) {
    activeValue.current = options[index]?.value ?? null;
    setActive(index);
  }
  function show(
    index = selected >= 0 ? selected : options.findIndex((o) => !o.disabled),
  ) {
    if (disabled || !options.some((o) => !o.disabled)) return;
    activate(
      index >= 0 && !options[index]?.disabled
        ? index
        : options.findIndex((o) => !o.disabled),
    );
    const rect = trigger.current!.getBoundingClientRect();
    setPosition((old) => ({
      ...old,
      width: Math.min(Math.max(rect.width, 220), window.innerWidth - 24),
    }));
    setOpen(true);
  }
  function choose(index: number) {
    const option = options[index];
    if (!option || option.disabled) return;
    onChange({ target: { value: option.value } });
    setOpen(false);
    trigger.current?.focus({ preventScroll: true });
  }
  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);
  useLayoutEffect(() => {
    if (!open) return;
    const enabled = options.findIndex((o) => !o.disabled);
    if (enabled < 0) {
      setOpen(false);
      return;
    }
    const retained = options.findIndex(
      (o) => o.value === activeValue.current && !o.disabled,
    );
    const next =
      retained >= 0
        ? retained
        : selected >= 0 && !options[selected].disabled
          ? selected
          : enabled;
    activeValue.current = options[next].value;
    setActive(next);
  }, [open, options, selected]);
  useLayoutEffect(() => {
    if (!open) return;
    let frame = 0;
    function place() {
      const rect = trigger.current!.getBoundingClientRect();
      if (rect.bottom < 0 || rect.top > window.innerHeight) {
        setOpen(false);
        return;
      }
      const availableBelow = window.innerHeight - rect.bottom - 16;
      const availableAbove = rect.top - 16;
      const above = availableBelow < 180 && availableAbove > availableBelow;
      const maxHeight = Math.max(
        40,
        Math.min(280, above ? availableAbove : availableBelow),
      );
      const height = Math.min(
        maxHeight,
        menu.current?.scrollHeight || options.length * 40 + 12,
      );
      const width = Math.min(Math.max(rect.width, 220), window.innerWidth - 24);
      setPosition({
        left: Math.max(12, Math.min(rect.left, window.innerWidth - width - 12)),
        top: above ? Math.max(8, rect.top - height - 6) : rect.bottom + 6,
        width,
        maxHeight,
      });
    }
    const schedule = () => {
      if (!frame)
        frame = requestAnimationFrame(() => {
          frame = 0;
          place();
        });
    };
    place();
    const observer =
      typeof ResizeObserver === "undefined"
        ? null
        : new ResizeObserver(schedule);
    if (menu.current) observer?.observe(menu.current);
    if (trigger.current) observer?.observe(trigger.current);
    window.addEventListener("resize", schedule);
    window.addEventListener("scroll", schedule, true);
    const dismiss = (event: Event) => {
      const target = event.target as Node;
      if (!trigger.current?.contains(target) && !menu.current?.contains(target))
        setOpen(false);
    };
    document.addEventListener("pointerdown", dismiss, true);
    document.addEventListener("focusin", dismiss);
    return () => {
      cancelAnimationFrame(frame);
      observer?.disconnect();
      window.removeEventListener("resize", schedule);
      window.removeEventListener("scroll", schedule, true);
      document.removeEventListener("pointerdown", dismiss, true);
      document.removeEventListener("focusin", dismiss);
    };
  }, [open, options.length]);
  useLayoutEffect(() => {
    const list = menu.current;
    const option = list?.children[active] as HTMLElement | undefined;
    if (!open || !list || !option) return;
    // Keep the option visible without scrolling the document behind the portal.
    const listRect = list.getBoundingClientRect();
    const optionRect = option.getBoundingClientRect();
    if (optionRect.top < listRect.top)
      list.scrollTop += optionRect.top - listRect.top;
    else if (optionRect.bottom > listRect.bottom)
      list.scrollTop += optionRect.bottom - listRect.bottom;
  }, [active, open, listId]);
  function keyDown(event: KeyboardEvent<HTMLButtonElement>) {
    const enabled = options
      .map((option, i) => (option.disabled ? -1 : i))
      .filter((i) => i >= 0);
    if (!enabled.length) return;
    if (event.key === "Escape") {
      if (open) {
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
      }
      return;
    }
    if (event.key === "Tab") {
      setOpen(false);
      return;
    }
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      if (open) choose(active);
      else show();
      return;
    }
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
      event.preventDefault();
      let index = active;
      if (event.key === "Home") index = enabled[0];
      else if (event.key === "End") index = enabled[enabled.length - 1];
      else if (!open)
        index =
          selected >= 0 && !options[selected].disabled ? selected : enabled[0];
      else {
        const at = enabled.indexOf(active);
        index =
          enabled[
            (at + (event.key === "ArrowDown" ? 1 : -1) + enabled.length) %
              enabled.length
          ];
      }
      show(index);
      return;
    }
    if (
      event.key.length === 1 &&
      !event.ctrlKey &&
      !event.metaKey &&
      !event.altKey
    ) {
      event.preventDefault();
      const now = Date.now();
      search.current = {
        text:
          (now - search.current.at < 600 ? search.current.text : "") +
          event.key.toLowerCase(),
        at: now,
      };
      const index = options.findIndex(
        (o) =>
          !o.disabled && o.label.toLowerCase().startsWith(search.current.text),
      );
      if (index >= 0) show(index);
    }
  }
  return (
    <>
      <button
        {...label}
        id={triggerId}
        ref={trigger}
        type="button"
        role="combobox"
        value={value}
        disabled={disabled}
        className="select-trigger"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        aria-activedescendant={
          open && options[active] ? `${listId}-${active}` : undefined
        }
        onClick={() => (open ? setOpen(false) : show())}
        onKeyDown={keyDown}
      >
        <span>{options[selected]?.label ?? "Choose an option"}</span>
        <ChevronDown size={16} aria-hidden="true" />
      </button>
      {open &&
        createPortal(
          <div
            ref={menu}
            id={listId}
            role="listbox"
            aria-label={
              label["aria-label"] ? `${label["aria-label"]} options` : undefined
            }
            aria-labelledby={
              label["aria-labelledby"] ??
              (label["aria-label"] ? undefined : triggerId)
            }
            className="select-menu"
            style={position}
          >
            {options.map((option, i) => (
              <div
                key={option.value}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={i === selected}
                aria-disabled={option.disabled || undefined}
                data-value={option.value}
                data-active={i === active || undefined}
                className="select-option"
                onPointerMove={() => !option.disabled && activate(i)}
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => choose(i)}
              >
                <span>{option.label}</span>
                {i === selected && <Check size={16} aria-hidden="true" />}
              </div>
            ))}
          </div>,
          document.body,
        )}
    </>
  );
});
