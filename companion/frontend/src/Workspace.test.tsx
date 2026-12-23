import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { Workspace } from "./Workspace";
import { parseFleet, type Fleet } from "./data";
import type { Query } from "./controller-data";
import fixture from "./demo-fixture.json";
const fleet = parseFleet(fixture);
function navigate(hash: string) {
  act(() => {
    location.hash = hash;
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  });
}
afterEach(() => vi.restoreAllMocks());
it("keeps local demo default and only mounts authentication on explicit mode entry", async () => {
  location.hash = "#overview";
  const local = { load: vi.fn(async () => fleet) },
    auth = { read: vi.fn() };
  render(<Workspace localAdapter={local} authenticatedAdapter={auth} />);
  await screen.findByRole("button", { name: "Try a guided demo" });
  expect(auth.read).not.toHaveBeenCalled();
  expect(
    screen.getByRole("link", { name: "Authenticated controller" }),
  ).toHaveAttribute("href", "#controller");
  navigate("#controller");
  expect(screen.getByLabelText("Access token")).toBeVisible();
  expect(screen.queryByText("DEMO WORKSPACE")).not.toBeInTheDocument();
  expect(local.load).toHaveBeenCalledTimes(1);
  expect(auth.read).not.toHaveBeenCalled();
  expect(
    screen.getByRole("link", { name: "Local snapshot inspector" }),
  ).toHaveAttribute("href", "#overview");
  navigate("#overview");
  await screen.findByRole("button", { name: "Try a guided demo" });
  expect(local.load).toHaveBeenCalledTimes(2);
});
it("direct authenticated entry makes no snapshot requests and leaving clears token and late replies", async () => {
  location.hash = "#controller";
  let resolve!: (value: unknown) => void, signal!: AbortSignal;
  const local = { load: vi.fn(async () => fleet) };
  const auth = {
    read: vi.fn((_query: Query, _token: string, abort: AbortSignal) => {
      signal = abort;
      return new Promise((r) => {
        resolve = r;
      });
    }),
  };
  render(<Workspace localAdapter={local} authenticatedAdapter={auth} />);
  expect(local.load).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText("Access token"), {
    target: { value: "test-token" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  navigate("#overview");
  expect(signal.aborted).toBe(true);
  await act(async () => {
    resolve({ actor: "late actor", platform_admin: false });
  });
  expect(screen.queryByText("late actor")).not.toBeInTheDocument();
  navigate("#controller");
  expect(screen.getByLabelText("Access token")).toHaveValue("");
  expect(auth.read).toHaveBeenCalledTimes(1);
});
it("aborts pending local work on authenticated entry and ignores its late result", async () => {
  location.hash = "#overview";
  let signal!: AbortSignal, resolve!: (value: Fleet) => void;
  const local = {
    load: vi.fn((s?: AbortSignal) => {
      signal = s!;
      return new Promise<Fleet>((r) => {
        resolve = r;
      });
    }),
  };
  render(
    <Workspace localAdapter={local} authenticatedAdapter={{ read: vi.fn() }} />,
  );
  navigate("#controller");
  expect(signal.aborted).toBe(true);
  await act(async () => {
    resolve(fleet);
  });
  expect(
    screen.getByRole("heading", { name: "Connect to your controller" }),
  ).toBeVisible();
  expect(screen.queryByText("DEMO WORKSPACE")).not.toBeInTheDocument();
});
it("disables real credential entry on HTTP without calling either endpoint", () => {
  location.hash = "#controller";
  const fetchSpy = vi.spyOn(globalThis, "fetch");
  render(<Workspace />);
  expect(screen.getByLabelText("Access token")).toBeDisabled();
  expect(screen.getByRole("status")).toHaveTextContent(
    "Authentication is unavailable on this local HTTP preview",
  );
  expect(fetchSpy).not.toHaveBeenCalled();
});
