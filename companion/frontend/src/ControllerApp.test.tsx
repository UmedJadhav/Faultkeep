import { selectOption } from "./test-select";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import ControllerApp from "./ControllerApp";
import { ControllerError } from "./controller-data";
import type { Query } from "./controller-data";

const empty = { rows: [], next: null, partial: false };
function adapter() {
  return {
    read: vi.fn(async (query: Query) => {
      if (query.kind === "session")
        return { actor: "alice", platform_admin: false };
      if (query.kind === "projects")
        return {
          ...empty,
          rows: [
            { id: "project-a", name: "Project A" },
            { id: "project-b", name: "Project B" },
          ],
        };
      if (query.kind === "services")
        return {
          ...empty,
          rows: [
            {
              id: "svc",
              name: "Private service A",
              desired_generation: "3",
              observed_generation: "2",
              desired_replicas: 2,
              assigned_replicas: 1,
              ready_replicas: 0,
              observed_at_ms: null,
            },
          ],
        };
      return empty;
    }),
  };
}
async function connect() {
  fireEvent.change(screen.getByLabelText("Access token"), {
    target: { value: "short-lived-token" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  await screen.findByText("alice");
  selectOption(screen.getByLabelText("Inspection scope"), "project:project-a");
  await screen.findByText("Private service A");
}
it("shows authenticated project data without platform inventory or demo fallback and clears on logout", async () => {
  render(<ControllerApp adapter={adapter()} />);
  expect(screen.getByRole("button", { name: "Connect" })).toBeDisabled();
  await connect();
  expect(
    screen.queryByRole("option", { name: /Platform inventory/ }),
  ).not.toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Local snapshot inspector" })).toHaveAttribute("href", "#overview");
  expect(screen.getByRole("heading", { name: "Evidence ledger" })).toBeVisible();
  expect(screen.getByText("Scoped view")).toBeVisible();
  expect(screen.getByText(/freshness is unavailable/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
  expect(screen.queryByText("Private service A")).not.toBeInTheDocument();
  expect(screen.getByLabelText("Access token")).toHaveValue("");
  expect(screen.queryByText("DEMO WORKSPACE")).not.toBeInTheDocument();
});
it("clears old project records immediately on scope change", async () => {
  const api = adapter();
  render(<ControllerApp adapter={api} />);
  await connect();
  api.read.mockImplementation(() => new Promise(() => {}));
  selectOption(screen.getByLabelText("Inspection scope"), "project:project-b");
  expect(screen.queryByText("Private service A")).not.toBeInTheDocument();
});
it("clears prior records on expired or denied credentials", async () => {
  const api = adapter();
  render(<ControllerApp adapter={api} />);
  await connect();
  api.read.mockRejectedValue(
    new ControllerError(
      "denied",
      "Access denied: token expired or project not granted.",
    ),
  );
  fireEvent.click(screen.getByRole("button", { name: "Refresh view" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Access denied");
  expect(screen.queryByText("Private service A")).not.toBeInTheDocument();
  expect(screen.getByLabelText("Access token")).toHaveValue("");
});
it("retains the same scoped data with explicit failure on a transient refresh error", async () => {
  const api = adapter();
  render(<ControllerApp adapter={api} />);
  await connect();
  api.read.mockRejectedValue(
    new ControllerError("unavailable", "Controller unavailable."),
  );
  fireEvent.click(screen.getByRole("button", { name: "Refresh view" }));
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Previous records are retained",
    ),
  );
  expect(screen.getByText("Private service A")).toBeVisible();
});
