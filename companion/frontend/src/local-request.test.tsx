import { act, fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { LocalRequestLab } from "./LocalRequestLab";

it("sends explicit bounded requests and displays a real receipt without automatic writes", async () => {
  const send = vi
    .fn()
    .mockResolvedValueOnce({
      sku: 1,
      name: "Local catalogue item 1",
      price_cents: 513,
      etag: "digest",
    })
    .mockResolvedValueOnce({ order_id: 42, committed: true });
  render(<LocalRequestLab send={send} />);
  expect(send).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Read catalogue item" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Waiting");
  await act(async () => {});
  expect(screen.getByRole("status")).toHaveTextContent("513 demo cents");
  fireEvent.change(screen.getByLabelText("Local order quantity"), {
    target: { value: "2" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Commit local demo order" }),
  );
  await act(async () => {});
  expect(send.mock.calls[1][1]).toEqual({
    route: "checkout",
    sku: 1,
    quantity: 2,
  });
  expect(screen.getByRole("status")).toHaveTextContent("Order 42 committed");
  expect(send).toHaveBeenCalledTimes(2);
});
it("rejects invalid input and preserves uncertainty for failed checkout without retry", async () => {
  const send = vi.fn().mockRejectedValue(new Error("Connection lost"));
  render(<LocalRequestLab send={send} />);
  fireEvent.change(screen.getByLabelText("Local item number"), {
    target: { value: "256" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Commit local demo order" }),
  );
  expect(send).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText("Local item number"), {
    target: { value: "1" },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Commit local demo order" }),
  );
  await act(async () => {});
  expect(screen.getByRole("alert")).toHaveTextContent(
    "an order may have committed",
  );
  expect(send).toHaveBeenCalledTimes(1);
});
it("prevents overlapping requests and cancels on unmount", () => {
  const send = vi.fn(() => new Promise(() => {}));
  const view = render(<LocalRequestLab send={send} />);
  fireEvent.click(
    screen.getByRole("button", { name: "Commit local demo order" }),
  );
  expect(
    screen.getByRole("button", { name: "Read catalogue item" }),
  ).toBeDisabled();
  const controller = (send.mock.calls as unknown as [AbortController][])[0][0];
  view.unmount();
  expect(controller.signal.aborted).toBe(true);
});
