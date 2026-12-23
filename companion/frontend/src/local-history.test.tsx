import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import {
  LocalHistory,
  historySegments,
  type LocalSample,
} from "./LocalHistory";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const point = (
  at: number,
  instance = "instance-a",
  value: number | null = 2,
): LocalSample => ({
  observed_at: at,
  instance,
  profile: "steady",
  throughput: value,
  latency_p95_ms: null,
  error_ratio: 0,
});
const envelope = (samples: LocalSample[]) => ({
  kind: "measured-local-demo-history",
  samples,
  limit: 120,
});
it("uses one tab stop with bounded arrow and first/last navigation", async () => {
  render(
    <LocalHistory
      load={async () => envelope([point(100), point(102), point(104)])}
    />,
  );
  const chart = await screen.findByRole("group", {
    name: "Measured application history chart",
  });
  const buttons = within(chart).getAllByRole("button");
  expect(buttons.map((button) => button.getAttribute("tabindex"))).toEqual([
    "-1",
    "-1",
    "0",
  ]);
  fireEvent.keyDown(buttons[2], { key: "ArrowLeft" });
  expect(buttons[1]).toHaveFocus();
  expect(buttons[1]).toHaveAttribute("aria-pressed", "true");
  expect(buttons.map((button) => button.getAttribute("tabindex"))).toEqual([
    "-1",
    "0",
    "-1",
  ]);
  fireEvent.keyDown(buttons[1], { key: "Home" });
  expect(buttons[0]).toHaveFocus();
  fireEvent.keyDown(buttons[0], { key: "ArrowLeft" });
  expect(buttons[0]).toHaveFocus();
  fireEvent.keyDown(buttons[0], { key: "End" });
  expect(buttons[2]).toHaveFocus();
  fireEvent.keyDown(buttons[2], { key: "ArrowRight" });
  expect(buttons[2]).toHaveFocus();
  expect(screen.getByRole("status")).toHaveTextContent(
    "1970-01-01T00:01:44.000Z",
  );
});
it("labels measured macOS history separately and preserves exact observation details", async () => {
  render(
    <LocalHistory
      load={async () => envelope([point(100, "checkout-instance-17")])}
    />,
  );
  expect(
    await screen.findByRole("region", { name: "Measured application history" }),
  ).toHaveTextContent("Measured macOS application history");
  expect(
    screen.getByText(
      /separate from the synthetic India walkthrough and snapshot data/,
    ),
  ).toBeVisible();
  expect(
    screen.getByRole("status", { name: "Selected measured sample" }),
  ).toHaveTextContent(/Observed at.*1970-01-01T00:01:40\.000Z/);
  expect(
    screen.getByRole("status", { name: "Selected measured sample" }),
  ).toHaveTextContent(/Completed requests.*2\.00/);
  expect(
    screen.getByRole("status", { name: "Selected measured sample" }),
  ).toHaveTextContent("checkout-instance-17");
});
it("follows only when enabled and visible, serializes requests, and pauses after errors", async () => {
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  let finish!: (value: unknown) => void;
  const load = vi
    .fn()
    .mockResolvedValueOnce(envelope([point(100)]))
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    )
    .mockRejectedValueOnce(new Error("Offline"))
    .mockResolvedValue(envelope([point(100), point(102)]));
  const view = render(<LocalHistory load={load} />);
  await screen.findByRole("group", {
    name: "Measured application history chart",
  });
  vi.useFakeTimers();
  await act(async () => {
    vi.advanceTimersByTime(15000);
  });
  expect(load).toHaveBeenCalledTimes(1);
  fireEvent.click(
    screen.getByRole("checkbox", {
      name: "Follow live history every 5 seconds",
    }),
  );
  await act(async () => {
    vi.advanceTimersByTime(5000);
  });
  expect(load).toHaveBeenCalledTimes(2);
  await act(async () => {
    vi.advanceTimersByTime(30000);
  });
  expect(load).toHaveBeenCalledTimes(2);
  await act(async () => {
    finish(envelope([point(100), point(102)]));
  });
  hidden.mockReturnValue(true);
  fireEvent(document, new Event("visibilitychange"));
  await act(async () => {
    vi.advanceTimersByTime(10000);
  });
  expect(load).toHaveBeenCalledTimes(2);
  expect(
    screen.getByText("Live follow paused while this tab is hidden."),
  ).toBeVisible();
  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  await act(async () => {
    vi.advanceTimersByTime(5000);
  });
  expect(load).toHaveBeenCalledTimes(3);
  expect(screen.getByRole("alert")).toHaveTextContent(
    "Previous history is retained",
  );
  await act(async () => {
    vi.advanceTimersByTime(15000);
  });
  expect(load).toHaveBeenCalledTimes(3);
  fireEvent.click(
    screen.getByRole("button", { name: "Refresh measured history" }),
  );
  await act(async () => {});
  expect(load).toHaveBeenCalledTimes(4);
  expect(
    screen.getByText("Live follow active. Next refresh in five seconds."),
  ).toBeVisible();
  view.unmount();
  await act(async () => {
    vi.advanceTimersByTime(15000);
  });
  expect(load).toHaveBeenCalledTimes(4);
});
it("never joins missing values, collection gaps or restarted instances", () => {
  const samples = [
    point(100),
    point(102),
    point(104, "instance-a", null),
    point(106),
    point(120),
    point(122, "instance-b"),
    point(124, "instance-b"),
  ];
  expect(
    historySegments(samples, "throughput").map((s) =>
      s.map((p) => p.observed_at),
    ),
  ).toEqual([[100, 102], [106], [120], [122, 124]]);
  expect(historySegments(samples, "latency_p95_ms")).toEqual([]);
});
it("loads real samples, inspects points by keyboard and retains evidence on refresh error", async () => {
  const load = vi
    .fn()
    .mockResolvedValueOnce(envelope([point(100), point(102)]))
    .mockRejectedValueOnce(new Error("Offline"));
  render(<LocalHistory load={load} />);
  expect(screen.getByLabelText("Loading measured history")).toHaveAttribute(
    "aria-busy",
    "true",
  );
  expect(screen.getByRole("status")).toHaveTextContent(
    "Reading measured traffic history",
  );
  expect(
    screen
      .getByLabelText("Loading measured history")
      .querySelector(".history-chart-skeleton"),
  ).toHaveAttribute("aria-hidden", "true");
  await screen.findByRole("group", {
    name: "Measured application history chart",
  });
  expect(
    screen.queryByLabelText("Loading measured history"),
  ).not.toBeInTheDocument();
  fireEvent.keyDown(
    screen.getByRole("button", { name: "00:01:40 UTC: 2.00, steady" }),
    { key: "Enter" },
  );
  expect(screen.getByRole("status")).toHaveTextContent(
    "1970-01-01T00:01:40.000Z",
  );
  fireEvent.click(
    screen.getByRole("button", { name: "Refresh measured history" }),
  );
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Previous history is retained",
  );
  expect(load).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("status")).toHaveTextContent(
    "1970-01-01T00:01:40.000Z",
  );
});
it("rejects non-increasing timestamps and aborts discovery on unmount", async () => {
  const { unmount } = render(
    <LocalHistory load={async () => envelope([point(102), point(100)])} />,
  );
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "History timestamps must increase",
  );
  expect(
    screen.queryByRole("group", { name: "Measured application history chart" }),
  ).not.toBeInTheDocument();
  unmount();
  let signal!: AbortSignal;
  const pending = render(
    <LocalHistory
      load={(controller) => {
        signal = controller.signal;
        return new Promise(() => {});
      }}
    />,
  );
  await act(async () => {});
  pending.unmount();
  expect(signal.aborted).toBe(true);
});
