import { selectOption } from "./test-select";
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { parseFleet } from "./data";
import fixture from "./demo-fixture.json";
const fleet = parseFleet(fixture);
const adapter = { load: vi.fn(async () => structuredClone(fleet)) };
beforeEach(() => {
  window.location.hash = "";
  adapter.load.mockReset().mockResolvedValue(structuredClone(fleet));
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute("open");
  };
});
async function navigate(hash: string) {
  window.location.hash = hash;
  fireEvent(window, new HashChangeEvent("hashchange"));
}
describe("inspection flows", () => {
  it("shows demo provenance and filters inventory by search, type and state", async () => {
    const user = userEvent.setup();
    window.location.hash = "#assets";
    render(<App adapter={adapter} />);
    await screen.findByText("DEMO WORKSPACE");
    expect(screen.getByText("No live infrastructure connected")).toBeVisible();
    await user.type(screen.getByLabelText("Search assets"), "atlas");
    expect(screen.getByText("2 of 6 assets")).toBeVisible();
    await user.click(
      screen.getByRole("button", { name: "More filters & sorting" }),
    );
    await selectOption(screen.getByLabelText("Asset status"), "degraded");
    expect(screen.getByText("1 of 6 assets")).toBeVisible();
    await selectOption(screen.getByLabelText("Asset type"), "vm");
    expect(screen.getByText("No matching assets")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(screen.getByText("6 of 6 assets")).toBeVisible();
  });
  it("navigates asset, process, associated plugin and browser history routes", async () => {
    window.location.hash = "#assets/atlas-bm-01/processes";
    render(<App adapter={adapter} />);
    await screen.findByText("Owned process hierarchy");
    await navigate(
      "#assets/atlas-bm-01/processes/process/atlas-bm-01%3A200%3Aboot-demo",
    );
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Ownership evidence")).toBeVisible();
    const association = within(dialog).getByRole("link", {
      name: "receipt-api",
    });
    expect(association.getAttribute("href")).toBe(
      "#assets/atlas-bm-01/plugins/plugin/receipt-api",
    );
    await navigate(association.getAttribute("href")!);
    await waitFor(() =>
      expect(
        within(screen.getByRole("dialog")).getByText("Desired generation"),
      ).toBeVisible(),
    );
    await userEvent.click(
      screen.getByRole("button", { name: "Close details" }),
    );
    fireEvent(window, new HashChangeEvent("hashchange"));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
  });
  it("keeps scroll and focus in place when switching sections of the same asset", async () => {
    window.location.hash = "#assets/atlas-bm-01/processes";
    render(<App adapter={adapter} />);
    await screen.findByText("Owned process hierarchy");
    const scroll = vi.spyOn(window, "scrollTo");
    scroll.mockClear();
    const tabs = screen.getByRole("navigation", { name: "Asset sections" });
    const plugins = within(tabs).getByRole("link", { name: /plugins/i });
    plugins.focus();
    await navigate("#assets/atlas-bm-01/plugins");
    expect(await screen.findByText("Plugin lifecycle")).toBeVisible();
    expect(scroll).not.toHaveBeenCalled();
    expect(plugins).toHaveFocus();

    const observability = within(tabs).getByRole("link", {
      name: /observability/i,
    });
    observability.focus();
    await navigate("#assets/atlas-bm-01/observability");
    expect(await screen.findByText("Metric explorer")).toBeVisible();
    expect(scroll).not.toHaveBeenCalled();
    expect(observability).toHaveFocus();

    await navigate("#assets/atlas-bm-02/overview");
    expect(await screen.findByRole("heading", { name: "atlas-bm-02" })).toBeVisible();
    expect(scroll).toHaveBeenCalledWith({ top: 0 });
  });
  it("shows unavailable measurements and empty process records without zero substitution", async () => {
    window.location.hash = "#assets/orion-vm-01";
    render(<App adapter={adapter} />);
    await screen.findByRole("heading", { name: "orion-vm-01" });
    expect(
      within(screen.getByRole("main")).getAllByText("Not measured"),
    ).toHaveLength(3);
    await navigate("#assets/orion-vm-01/processes");
    expect(
      await screen.findByText("No owned processes supplied"),
    ).toBeVisible();
  });
  it("shows stale recorded state and timestamp", async () => {
    window.location.hash = "#assets/nebula-vm-02";
    render(<App adapter={adapter} />);
    expect(
      await screen.findByText(/Values and recorded state \(ready\)/),
    ).toBeVisible();
    expect(screen.getByText(/2026-09-29 09:51:54 UTC/)).toBeVisible();
  });
  it("leads the overview with the complete attention and collection ledgers", async () => {
    render(<App adapter={adapter} />);
    await screen.findByRole("heading", { name: "Attention queue" });

    const main = screen.getByRole("main");
    const primary = main.querySelector<HTMLElement>(".overview-primary");
    const totals = main.querySelector<HTMLElement>(".overview-stats");
    expect(primary).toBeTruthy();
    expect(totals).toBeTruthy();
    expect(
      primary!.compareDocumentPosition(totals!) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(within(primary!).getAllByRole("link")).toHaveLength(9);
    expect(within(primary!).getAllByText("atlas-bm-02")).toHaveLength(2);
    expect(
      within(primary!).getByText(/Plugin generation mismatch/),
    ).toBeVisible();
    expect(
      within(primary!).getAllByText(
        "Deterministic demo fixture / companion/model.py (synthetic)",
      ),
    ).toHaveLength(6);
    expect(within(primary!).getByText("2026-09-29 09:59:47 UTC")).toBeVisible();
  });
  it("keeps last good data when refresh fails and supports retry", async () => {
    const user = userEvent.setup();
    render(<App adapter={adapter} />);
    await screen.findByText("DEMO WORKSPACE");
    adapter.load.mockRejectedValueOnce(new Error("Offline"));
    await user.click(screen.getByRole("button", { name: "Refresh snapshot" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Showing the last successful response",
    );
    expect(screen.getByText("DEMO WORKSPACE")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() =>
      expect(screen.queryByRole("alert")).not.toBeInTheDocument(),
    );
  });
  it("shows loading, initial error, partial source errors and empty inventory", async () => {
    let reject!: (e: Error) => void;
    adapter.load.mockImplementationOnce(
      () =>
        new Promise((_, r) => {
          reject = r;
        }),
    );
    render(<App adapter={adapter} />);
    expect(screen.getByLabelText("Loading fleet")).toBeVisible();
    reject(new Error("Invalid snapshot"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Invalid snapshot",
    );
    adapter.load.mockResolvedValueOnce({
      ...fleet,
      mode: "snapshot",
      assets: [],
      errors: ["Source 1 unavailable"],
    });
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Your fleet is waiting")).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent("Source 1 unavailable");
    expect(screen.queryByText("DEMO WORKSPACE")).not.toBeInTheDocument();
  });
  it("switches observation types and resolves missing deep links honestly", async () => {
    window.location.hash = "#observability";
    render(<App adapter={adapter} />);
    await screen.findByText("Metric explorer");
    await userEvent.click(screen.getByRole("button", { name: "Events" }));
    await screen.findByText("Collected events");
    await userEvent.click(screen.getByRole("button", { name: "Metrics" }));
    expect(screen.getAllByText("faultkeep_runtime_runnable")).toHaveLength(5);
    await navigate("#assets/missing");
    expect(await screen.findByText("Asset unavailable")).toBeVisible();
  });
});
