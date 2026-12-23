import { selectOption } from "./test-select";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "./App";
import { parseFleet } from "./data";
import fixture from "./demo-fixture.json";
const fleet = parseFleet(fixture);
beforeEach(() => {
  location.hash = "#overview";
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute("open");
  };
});
afterEach(() => vi.useRealTimers());
const adapter = { load: async () => structuredClone(fleet) };
it("plays, pauses, inspects and resets a guided rollout", async () => {
  render(<App adapter={adapter} />);
  await screen.findByRole("button", { name: "Try a guided demo" });
  await userEvent.click(
    screen.getByRole("button", { name: "Try a guided demo" }),
  );
  const user = userEvent.setup();
  await selectOption(screen.getByLabelText("Demo scenario"), "rollout");
  await user.click(screen.getByRole("button", { name: "Next stage" }));
  expect(
    screen.getByRole("button", { name: "2 New generation desired" }),
  ).toHaveAttribute("aria-pressed", "true");
  await user.click(
    screen.getByRole("link", { name: "Inspect affected asset" }),
  );
  fireEvent(window, new HashChangeEvent("hashchange"));
  await screen.findByText("Plugin lifecycle");
  expect(screen.getByText("Generation mismatch")).toBeVisible();
  await user.click(
    screen.getByRole("button", { name: "4 Generation converged" }),
  );
  expect(screen.queryByText("Generation mismatch")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Play story" })).toBeDisabled();
  await user.click(screen.getByRole("button", { name: "Replay" }));
  expect(
    screen.getByRole("button", { name: "1 Steady state" }),
  ).toHaveAttribute("aria-pressed", "true");
  vi.useFakeTimers();
  fireEvent.click(screen.getByRole("button", { name: "Play story" }));
  act(() => vi.advanceTimersByTime(4000));
  expect(
    screen.getByRole("button", { name: "2 New generation desired" }),
  ).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(screen.getByRole("button", { name: "Pause story" }));
  act(() => vi.advanceTimersByTime(8000));
  expect(
    screen.getByRole("button", { name: "2 New generation desired" }),
  ).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(screen.getByRole("button", { name: "Play story" }));
  act(() => vi.advanceTimersByTime(8000));
  expect(screen.getByText(/Story complete/)).toBeVisible();
});
it("opens workspace search by keyboard and navigates a selected result", async () => {
  render(<App adapter={adapter} />);
  await screen.findByRole("button", { name: "Try a guided demo" });
  await userEvent.click(
    screen.getByRole("button", { name: "Try a guided demo" }),
  );
  fireEvent.keyDown(window, { key: "k", ctrlKey: true });
  const dialog = screen.getByRole("dialog", { name: "Search workspace" }),
    input = within(dialog).getByRole("combobox");
  await userEvent.type(input, "receipt-api");
  expect(within(dialog).getAllByRole("option").length).toBe(10);
  fireEvent.keyDown(input, { key: "ArrowDown" });
  fireEvent.keyDown(input, { key: "Enter" });
  fireEvent(window, new HashChangeEvent("hashchange"));
  expect(await screen.findByText("Ownership evidence")).toBeVisible();
});
it("keeps the page still while navigating search results at a deep scroll position", async () => {
  render(<App adapter={adapter} />);
  await screen.findByRole("button", { name: "Try a guided demo" });
  const documentScroll = vi.spyOn(window, "scrollTo");
  documentScroll.mockClear();
  const scrollIntoView = vi.fn();
  const originalScroll = HTMLElement.prototype.scrollIntoView;
  HTMLElement.prototype.scrollIntoView = scrollIntoView;
  fireEvent.keyDown(window, { key: "k", ctrlKey: true });
  const dialog = screen.getByRole("dialog", { name: "Search workspace" });
  const input = within(dialog).getByRole("combobox");
  fireEvent.keyDown(input, { key: "ArrowDown" });
  expect(scrollIntoView).not.toHaveBeenCalled();
  expect(documentScroll).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole("button", { name: "Close search" }));
  HTMLElement.prototype.scrollIntoView = originalScroll;
  documentScroll.mockRestore();
});
it("keeps filters during drill-down and places unmeasured CPU last", async () => {
  location.hash = "#assets";
  render(<App adapter={adapter} />);
  await screen.findByText("6 of 6 assets");
  const user = userEvent.setup();
  await user.click(
    screen.getByRole("button", { name: "More filters & sorting" }),
  );
  await selectOption(screen.getByLabelText("Sort assets"), "cpu");
  expect(screen.getAllByRole("row").at(-1)).toHaveTextContent("orion-vm-01");
  await selectOption(screen.getByLabelText("Asset location"), "blr / rack-04");
  expect(screen.getByText("2 of 6 assets")).toBeVisible();
  await user.click(screen.getByRole("link", { name: "Inspect atlas-bm-02" }));
  fireEvent(window, new HashChangeEvent("hashchange"));
  await screen.findByRole("heading", { name: "atlas-bm-02" });
  await user.click(screen.getByRole("link", { name: "← Back to assets" }));
  fireEvent(window, new HashChangeEvent("hashchange"));
  await screen.findByText("2 of 6 assets");
  expect(screen.getByLabelText("Asset location")).toHaveValue("blr / rack-04");
  await user.click(screen.getByRole("button", { name: "Reset filters" }));
  expect(screen.getByText("6 of 6 assets")).toBeVisible();
});
it("hides simulation controls on snapshot data", async () => {
  render(
    <App adapter={{ load: async () => ({ ...fleet, mode: "snapshot" }) }} />,
  );
  await screen.findByText("LOCAL SNAPSHOTS");
  expect(screen.queryByLabelText("Demo scenario")).not.toBeInTheDocument();
});
