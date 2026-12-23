import { act, fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { LocalOrders } from "./LocalOrders";

const ledger = {
  observed_at: 1791120000,
  instance: "a".repeat(32),
  retained: 1,
  limit: 25,
  orders: [
    { id: 42, created_at: 1791119999, sku: 1, quantity: 2, total_cents: 1026 },
  ],
};
it("reads only explicitly and preserves durable rows across a changed application instance", async () => {
  const load = vi
    .fn()
    .mockResolvedValueOnce(ledger)
    .mockResolvedValueOnce({ ...ledger, instance: "b".repeat(32) });
  render(<LocalOrders load={load} />);
  expect(load).not.toHaveBeenCalled();
  fireEvent.click(
    screen.getByRole("button", { name: "Read committed orders" }),
  );
  expect(screen.getByText("Loading durable orders…")).toBeVisible();
  expect(document.querySelector(".ledger-skeleton")).toHaveAttribute(
    "aria-hidden",
    "true",
  );
  await act(async () => {});
  expect(screen.getByRole("rowheader", { name: "42" })).toBeVisible();
  expect(screen.getByText("1026")).toBeVisible();
  expect(
    screen.getByRole("region", { name: "Committed orders table" }),
  ).toHaveAttribute("aria-describedby", "ledger-scroll-hint");
  expect(document.querySelector(".ledger-skeleton")).not.toBeInTheDocument();
  fireEvent.click(
    screen.getByRole("button", { name: "Read committed orders" }),
  );
  await act(async () => {});
  expect(screen.getByText("b".repeat(32))).toBeVisible();
  expect(screen.getByRole("rowheader", { name: "42" })).toBeVisible();
});
it("retains the previous read on invalid or failed refresh and never retries", async () => {
  const load = vi
    .fn()
    .mockResolvedValueOnce(ledger)
    .mockResolvedValueOnce({ ...ledger, retained: 2 });
  render(<LocalOrders load={load} />);
  fireEvent.click(
    screen.getByRole("button", { name: "Read committed orders" }),
  );
  await act(async () => {});
  fireEvent.click(
    screen.getByRole("button", { name: "Read committed orders" }),
  );
  await act(async () => {});
  expect(screen.getByRole("alert")).toHaveTextContent(
    "previous read, not current state",
  );
  expect(screen.getByRole("rowheader", { name: "42" })).toBeVisible();
  expect(load).toHaveBeenCalledTimes(2);
});
it("shows an empty store without invented orders and cancels pending reads", async () => {
  const load = vi
    .fn()
    .mockResolvedValueOnce({ ...ledger, retained: 0, orders: [] })
    .mockImplementationOnce(() => new Promise(() => {}));
  const view = render(<LocalOrders load={load} />);
  fireEvent.click(
    screen.getByRole("button", { name: "Read committed orders" }),
  );
  await act(async () => {});
  expect(
    screen.getByText("No orders have been committed in this store."),
  ).toBeVisible();
  fireEvent.click(
    screen.getByRole("button", { name: "Read committed orders" }),
  );
  expect(screen.getByRole("button")).toBeDisabled();
  const controller = load.mock.calls[1][0] as AbortController;
  view.unmount();
  expect(controller.signal.aborted).toBe(true);
});
