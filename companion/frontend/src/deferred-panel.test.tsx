import { lazy } from "react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { DeferredPanel } from "./DeferredPanel";

it("reserves an accessible loading surface until the optional module loads", async () => {
  let resolve!: (module: { default: () => React.ReactNode }) => void;
  const Panel = lazy(
    () =>
      new Promise<{ default: () => React.ReactNode }>((done) => {
        resolve = done;
      }),
  );
  render(
    <DeferredPanel label="measurements">
      <Panel />
    </DeferredPanel>,
  );
  expect(screen.getByLabelText("Loading measurements")).toHaveAttribute(
    "aria-busy",
    "true",
  );
  expect(screen.getByRole("status")).toHaveTextContent("Loading measurements");
  await act(async () => {
    resolve({ default: () => <p>Measured panel ready</p> });
  });
  expect(screen.getByText("Measured panel ready")).toBeVisible();
  expect(
    screen.queryByLabelText("Loading measurements"),
  ).not.toBeInTheDocument();
});

it("contains a chunk failure without disabling the surrounding workspace", async () => {
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  const click = vi.fn();
  const Panel = lazy(async () => {
    throw new Error("Chunk unavailable");
  });
  try {
    render(
      <>
        <button onClick={click}>Existing workspace action</button>
        <DeferredPanel label="measurements">
          <Panel />
        </DeferredPanel>
      </>,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No workload operation will be retried",
    );
    expect(screen.getByRole("button", { name: "Reload page" })).toBeEnabled();
    fireEvent.click(
      screen.getByRole("button", { name: "Existing workspace action" }),
    );
    expect(click).toHaveBeenCalledTimes(1);
  } finally {
    error.mockRestore();
  }
});
