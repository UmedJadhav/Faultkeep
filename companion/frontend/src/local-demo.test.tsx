import { selectOption } from "./test-select";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import App from "./App";
import { LocalDemoControls } from "./LocalDemoControls";
import { parseFleet, type Fleet } from "./data";
import fixture from "./demo-fixture.json";
const measured = { ...parseFleet(fixture), mode: "snapshot" as const };
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("opts into sequential refresh, keeps content visible, and aborts pending work on pause", async () => {
  vi.useFakeTimers();
  location.hash = "#overview";
  let finish!: (fleet: Fleet) => void, signal: AbortSignal | undefined;
  const load = vi
    .fn()
    .mockResolvedValueOnce(measured)
    .mockImplementation((s) => {
      signal = s;
      return new Promise<Fleet>((resolve) => {
        finish = resolve;
      });
    });
  const { unmount } = render(<App adapter={{ load }} />);
  expect(screen.getByLabelText("Loading fleet")).toHaveAttribute(
    "aria-busy",
    "true",
  );
  await act(async () => {});
  await act(async () => {
    vi.advanceTimersByTime(20000);
  });
  expect(load).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByLabelText("Auto-refresh every 5 seconds"));
  await act(async () => {
    vi.advanceTimersByTime(5000);
  });
  expect(load).toHaveBeenCalledTimes(2);
  expect(screen.queryByLabelText("Loading fleet")).not.toBeInTheDocument();
  expect(screen.getByText("What would you like to check?")).toBeVisible();
  await act(async () => {
    vi.advanceTimersByTime(25000);
  });
  expect(load).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByLabelText("Auto-refresh every 5 seconds"));
  expect(signal!.aborted).toBe(true);
  await act(async () => {
    finish({ ...measured, assets: [] });
  });
  expect(screen.queryByText("Your fleet is waiting")).not.toBeInTheDocument();
  unmount();
  await act(async () => {
    vi.advanceTimersByTime(10000);
  });
  expect(load).toHaveBeenCalledTimes(2);
});
it("pauses refresh while hidden, resumes once visible, and stops automatic retries after errors", async () => {
  vi.useFakeTimers();
  let hidden = false;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  const load = vi
    .fn()
    .mockResolvedValueOnce(measured)
    .mockRejectedValueOnce(new Error("Offline"));
  render(<App adapter={{ load }} />);
  await act(async () => {});
  fireEvent.click(screen.getByLabelText("Auto-refresh every 5 seconds"));
  act(() => {
    hidden = true;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await act(async () => {
    vi.advanceTimersByTime(15000);
  });
  expect(load).toHaveBeenCalledTimes(1);
  act(() => {
    hidden = false;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await act(async () => {
    vi.advanceTimersByTime(5000);
  });
  expect(load).toHaveBeenCalledTimes(2);
  expect(
    screen.getByLabelText("Auto-refresh every 5 seconds"),
  ).not.toBeChecked();
  expect(screen.getByRole("alert")).toHaveTextContent(
    "last successful response",
  );
  await act(async () => {
    vi.advanceTimersByTime(15000);
  });
  expect(load).toHaveBeenCalledTimes(2);
});
it("defaults legacy ownership scope and labels measured local components separately", async () => {
  expect(parseFleet(fixture).assets[0].collection_scope).toBe("faultkeep");
  location.hash = "#plugins";
  const local = {
    ...measured,
    assets: measured.assets.map((a) => ({
      ...a,
      collection_scope: "local-demo" as const,
      plugins: a.plugins.map((p) => ({
        ...p,
        current_generation: null,
        desired_generation: null,
      })),
    })),
  };
  render(<App adapter={{ load: async () => local }} />);
  await screen.findByRole("heading", { name: "Application components" });
  expect(screen.getAllByText("Not applicable").length).toBeGreaterThan(0);
  expect(
    screen.queryByRole("button", { name: "Try a guided demo" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("heading", { name: "Plugin generations" }),
  ).not.toBeInTheDocument();
});
const config = (profile = "steady") => ({
  profile,
  requests_per_second_target: 4.234,
  profiles: ["steady", "errors"],
  max_rps: 20,
  fault_injection: profile === "errors",
});
const response = (body: unknown) =>
  new Response(JSON.stringify(body), {
    headers: { "Content-Type": "application/json" },
  });
it("changes only the chosen local workload on explicit apply and refreshes confirmed status", async () => {
  vi.stubGlobal("location", new URL("http://127.0.0.1:8876"));
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(
      response({
        kind: "measured-local-demo",
        faultkeep_managed: false,
        configuration: config(),
      }),
    )
    .mockResolvedValueOnce(response(config("errors")))
    .mockResolvedValueOnce(
      response({
        kind: "measured-local-demo",
        faultkeep_managed: false,
        configuration: config("errors"),
      }),
    );
  vi.stubGlobal("fetch", fetchMock);
  render(<LocalDemoControls />);
  expect(await screen.findByRole("status")).toHaveTextContent(
    "4.2 requests/s at last status refresh · generator ceiling 20",
  );
  selectOption(screen.getByLabelText("Local workload profile"), "errors");
  expect(screen.getByText("Preview · not applied")).toBeVisible();
  expect(screen.getByText(/every fifth business request/)).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("Active: steady");
  expect(fetchMock).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Apply local workload" }));
  await act(async () => {});
  expect(fetchMock.mock.calls[1][0]).toBe("/api/local-demo/profile");
  expect(fetchMock.mock.calls[1][1].body).toBe('{"profile":"errors"}');
  expect(screen.getByRole("status")).toHaveTextContent("Active: errors");
  expect(screen.getByText("Confirmed profile")).toBeVisible();
});
it("shows discovery skeletons and disables stale controls when a status reload fails", async () => {
  vi.stubGlobal("location", new URL("http://127.0.0.1:8876"));
  let finish!: (response: Response) => void;
  const fetchMock = vi
    .fn()
    .mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          finish = resolve;
        }),
    )
    .mockRejectedValueOnce(new Error("Disconnected"));
  vi.stubGlobal("fetch", fetchMock);
  render(<LocalDemoControls />);
  expect(screen.getByLabelText("Loading workload controls")).toHaveAttribute(
    "aria-busy",
    "true",
  );
  await act(async () =>
    finish(
      response({
        kind: "measured-local-demo",
        faultkeep_managed: false,
        configuration: config(),
      }),
    ),
  );
  expect(
    screen.queryByLabelText("Loading workload controls"),
  ).not.toBeInTheDocument();
  selectOption(screen.getByLabelText("Local workload profile"), "burst");
  fireEvent.click(
    screen.getByRole("button", { name: "Reload workload status" }),
  );
  await screen.findByRole("alert");
  expect(screen.queryByText("Confirmed profile")).not.toBeInTheDocument();
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  expect(
    screen.getByRole("button", { name: "Apply local workload" }),
  ).toBeDisabled();
});
it("aborts local control discovery on unmount and prevents invalid capability activation", async () => {
  vi.stubGlobal("location", new URL("http://127.0.0.1:8876"));
  let signal!: AbortSignal;
  const fetchMock = vi.fn().mockImplementation((_url, options) => {
    signal = options.signal;
    return new Promise(() => {});
  });
  vi.stubGlobal("fetch", fetchMock);
  const { unmount } = render(<LocalDemoControls />);
  unmount();
  expect(signal.aborted).toBe(true);
  fetchMock.mockResolvedValueOnce(
    response({
      kind: "measured-local-demo",
      faultkeep_managed: true,
      configuration: config(),
    }),
  );
  render(<LocalDemoControls />);
  await screen.findByRole("alert");
  expect(
    screen.getByRole("button", { name: "Apply local workload" }),
  ).toBeDisabled();
});
it("requires explicit lifecycle acknowledgment and waits for confirmed restart status", async () => {
  vi.stubGlobal("location", new URL("http://127.0.0.1:8896"));
  const discovery = (pending: boolean, restarts: number) =>
    response({
      kind: "measured-local-demo",
      faultkeep_managed: false,
      configuration: config(),
      lifecycle: { restart_pending: pending, restarts, restart_limit: 5 },
    });
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(discovery(false, 0))
    .mockResolvedValueOnce(response({ accepted: true }))
    .mockResolvedValueOnce(discovery(true, 0))
    .mockResolvedValueOnce(discovery(false, 1));
  vi.stubGlobal("fetch", fetchMock);
  render(<LocalDemoControls />);
  await screen.findByText("Application lifecycle · 0/5 restarts used");
  fireEvent.click(
    screen.getByText("Application lifecycle · 0/5 restarts used"),
  );
  const restart = screen.getByRole("button", {
    name: "Restart local application",
  });
  expect(restart).toBeDisabled();
  fireEvent.click(
    screen.getByLabelText(
      "I understand the local application's session counters will reset",
    ),
  );
  expect(fetchMock).toHaveBeenCalledTimes(1);
  fireEvent.click(restart);
  await screen.findByText(/Restart requested/);
  expect(fetchMock.mock.calls[1][0]).toBe("/api/local-demo/restart");
  expect(fetchMock.mock.calls[1][1].body).toBe('{"restart":true}');
  expect(
    screen.queryByRole("button", { name: "Restart local application" }),
  ).not.toBeInTheDocument();
  fireEvent.click(
    screen.getByRole("button", { name: "Reload workload status" }),
  );
  await screen.findByText("Application lifecycle · 1/5 restarts used");
  expect(
    screen.getByRole("button", { name: "Restart local application" }),
  ).toBeDisabled();
});
