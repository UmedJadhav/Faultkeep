import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { expect, it, vi } from "vitest";
import { Select } from "./Select";
function Example({ disabled = false }: { disabled?: boolean }) {
  const [value, setValue] = useState("a");
  return (
    <>
      <label id="test-label">Region</label>
      <Select
        aria-labelledby="test-label"
        value={value}
        disabled={disabled}
        onChange={(e) => setValue(e.target.value)}
      >
        <option value="a">Alpha</option>
        <option value="b" disabled>
          Bravo unavailable
        </option>
        <option value="c">Chennai</option>
        <option value="d">Delhi</option>
      </Select>
      <button>Outside</button>
    </>
  );
}
it("uses an intentional listbox with keyboard navigation, disabled skipping and focus return", async () => {
  render(<Example />);
  const user = userEvent.setup(),
    trigger = screen.getByRole("combobox", { name: "Region" });
  expect(document.querySelector("select")).toBeNull();
  trigger.focus();
  await user.keyboard("{ArrowDown}{ArrowDown}");
  expect(trigger).toHaveAttribute(
    "aria-activedescendant",
    screen.getByRole("option", { name: "Chennai" }).id,
  );
  await user.keyboard("{Enter}");
  expect(trigger).toHaveTextContent("Chennai");
  expect(trigger).toHaveFocus();
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  await user.keyboard("{End}{Enter}");
  expect(trigger).toHaveTextContent("Delhi");
  await user.keyboard("{Home}{Enter}");
  expect(trigger).toHaveTextContent("Alpha");
  await user.keyboard("c{Enter}");
  expect(trigger).toHaveTextContent("Chennai");
  await user.keyboard("{ArrowUp}{Home}{Escape}");
  expect(trigger).toHaveTextContent("Chennai");
  expect(trigger).toHaveFocus();
});
it("closes on outside click and Tab without stealing focus or changing selection", async () => {
  render(<Example />);
  const user = userEvent.setup(),
    trigger = screen.getByRole("combobox", { name: "Region" });
  await user.click(trigger);
  await user.click(screen.getByRole("button", { name: "Outside" }));
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Outside" })).toHaveFocus();
  await user.click(trigger);
  await user.tab();
  expect(trigger).toHaveAttribute("aria-expanded", "false");
  expect(trigger).toHaveTextContent("Alpha");
});
it("supports pointer selection, blocks disabled options and cleans up a menu on disable or unmount", async () => {
  const { rerender, unmount } = render(<Example />);
  const trigger = screen.getByRole("combobox", { name: "Region" });
  fireEvent.click(trigger);
  fireEvent.click(screen.getByRole("option", { name: "Bravo unavailable" }));
  expect(trigger).toHaveTextContent("Alpha");
  fireEvent.click(screen.getByRole("option", { name: "Delhi" }));
  expect(trigger).toHaveTextContent("Delhi");
  fireEvent.click(trigger);
  rerender(<Example disabled />);
  expect(trigger).toBeDisabled();
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  unmount();
  expect(document.querySelector(".select-menu")).toBeNull();
});
it("ports the menu beyond clipping containers and constrains it to the viewport", () => {
  const rect = vi
    .spyOn(HTMLElement.prototype, "getBoundingClientRect")
    .mockReturnValue({
      x: 950,
      y: 700,
      left: 950,
      right: 1080,
      top: 700,
      bottom: 740,
      width: 130,
      height: 40,
      toJSON: () => ({}),
    });
  const { container, unmount } = render(
    <div style={{ overflow: "hidden" }}>
      <Example />
    </div>,
  );
  fireEvent.click(screen.getByRole("combobox", { name: "Region" }));
  const menu = screen.getByRole("listbox");
  expect(container.contains(menu)).toBe(false);
  expect(menu.parentElement).toBe(document.body);
  expect(
    parseFloat(menu.style.left) + parseFloat(menu.style.width),
  ).toBeLessThanOrEqual(window.innerWidth);
  expect(parseFloat(menu.style.top)).toBeLessThan(700);
  unmount();
  rect.mockRestore();
});
it("scrolls only the portaled list when keyboard navigation reaches an offscreen option", async () => {
  const documentScroll = vi.spyOn(window, "scrollTo");
  const scrollIntoView = vi.fn();
  const originalScroll = HTMLElement.prototype.scrollIntoView;
  HTMLElement.prototype.scrollIntoView = scrollIntoView;
  const { unmount } = render(<Example />);
  const trigger = screen.getByRole("combobox", { name: "Region" });
  fireEvent.click(trigger);
  const list = screen.getByRole("listbox");
  const option = screen.getByRole("option", { name: "Delhi" });
  vi.spyOn(list, "getBoundingClientRect").mockReturnValue({
    top: 100, bottom: 140,
  } as DOMRect);
  vi.spyOn(option, "getBoundingClientRect").mockReturnValue({
    top: 220, bottom: 260,
  } as DOMRect);
  fireEvent.keyDown(trigger, { key: "End" });
  expect(list.scrollTop).toBe(120);
  expect(scrollIntoView).not.toHaveBeenCalled();
  expect(documentScroll).not.toHaveBeenCalled();
  unmount();
  HTMLElement.prototype.scrollIntoView = originalScroll;
  documentScroll.mockRestore();
});

it("keeps an enabled active option when refreshed options change or the selection becomes disabled", () => {
  const change = vi.fn();
  const { rerender } = render(
    <Select aria-label="Dynamic" value="a" onChange={change}>
      <option value="a">Alpha</option>
      <option value="b">Bravo</option>
    </Select>,
  );
  const trigger = screen.getByRole("combobox", { name: "Dynamic" });
  fireEvent.click(trigger);
  rerender(
    <Select aria-label="Dynamic" value="a" onChange={change}>
      <option value="a" disabled>
        Alpha unavailable
      </option>
      <option value="c">Chennai</option>
    </Select>,
  );
  expect(trigger).toHaveAttribute(
    "aria-activedescendant",
    screen.getByRole("option", { name: "Chennai" }).id,
  );
  fireEvent.keyDown(trigger, { key: "Enter" });
  expect(change).toHaveBeenCalledWith({ target: { value: "c" } });
  fireEvent.click(trigger);
  rerender(
    <Select aria-label="Dynamic" value="a" onChange={change}>
      <option value="a" disabled>
        Unavailable
      </option>
    </Select>,
  );
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
});

it("labels a portaled menu through a wrapping label and uses measured multiline height above the trigger", () => {
  const rect = vi
    .spyOn(HTMLElement.prototype, "getBoundingClientRect")
    .mockReturnValue({
      x: 100,
      y: 700,
      left: 100,
      right: 280,
      top: 700,
      bottom: 740,
      width: 180,
      height: 40,
      toJSON: () => ({}),
    });
  const height = vi
    .spyOn(HTMLElement.prototype, "scrollHeight", "get")
    .mockReturnValue(240);
  const { unmount } = render(
    <label>
      Long region
      <Select value="a" onChange={() => {}}>
        <option value="a">
          A long location with a descriptive name that wraps across several
          lines
        </option>
      </Select>
    </label>,
  );
  const trigger = screen.getByRole("combobox", { name: /Long region/ });
  fireEvent.click(trigger);
  const menu = screen.getByRole("listbox", { name: /Long region/ });
  expect(menu).toHaveAttribute("aria-labelledby", trigger.id);
  expect(parseFloat(menu.style.top) + 240).toBeLessThan(700);
  unmount();
  rect.mockRestore();
  height.mockRestore();
});
