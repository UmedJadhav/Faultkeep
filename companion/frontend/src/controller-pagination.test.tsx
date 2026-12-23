import { selectOption } from "./test-select";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { expect, it, vi } from "vitest";
import ControllerApp from "./ControllerApp";
import {
  ControllerError,
  parseControllerPage,
  projectSchema,
  sessionSchema,
} from "./controller-data";
import type { ControllerAdapter } from "./controller-data";

const ids = (prefix: string) =>
  Array.from(
    { length: 101 },
    (_, i) => `${prefix}${String(i).padStart(3, "0")}`,
  );
const projects = ids("p").map((id) => ({ id, name: `Project ${id}` }));
const services = ids("s").map((id) => ({
  id,
  name: `Service ${id}`,
  desired_generation: "1",
  observed_generation: "1",
  desired_replicas: 1,
  assigned_replicas: 1,
  ready_replicas: 1,
  observed_at_ms: null,
}));
const placements = ids("a").map((id) => ({
  id,
  service_id: "s000",
  revision_id: "r1",
  replica_ordinal: 0,
  generation: "1",
}));
const nodes = ids("n").map((id) => ({
  id,
  state: "ready",
  agent_version: null,
  observed_at_ms: null,
}));
function api() {
  return {
    read: vi.fn<ControllerAdapter["read"]>(async (q) => {
      if (q.kind === "session") return { actor: "alice", platform_admin: true };
      if (!("after" in q)) throw new Error("Unexpected detail query");
      const list =
        q.kind === "projects"
          ? projects
          : q.kind === "services"
            ? services
            : q.kind === "placements"
              ? placements
              : nodes;
      const remaining = list.filter((row) => row.id > (q.after ?? ""));
      const rows = remaining.slice(0, q.limit);
      return {
        rows,
        next: remaining.length > q.limit ? rows.at(-1)!.id : null,
        partial: remaining.length > q.limit,
      };
    }),
  };
}
async function connect(mock: ReturnType<typeof api>) {
  render(<ControllerApp adapter={mock} />);
  fireEvent.change(screen.getByLabelText("Access token"), {
    target: { value: "token" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  await screen.findByText("alice");
}
async function select(scope: string) {
  selectOption(screen.getByLabelText("Inspection scope"), scope);
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Refresh view" })).toBeEnabled(),
  );
}
const click = (name: string) =>
  fireEvent.click(screen.getByRole("button", { name }));

it("reaches projects and inventory beyond 100 without accumulating rows or automatic fetching", async () => {
  const mock = api();
  await connect(mock);
  expect(mock.read).toHaveBeenCalledTimes(2);
  expect(
    screen.queryByRole("option", { name: "Project p100" }),
  ).not.toBeInTheDocument();
  click("Next projects");
  await waitFor(() =>
    expect(
      screen.getByRole("navigation", { name: "Projects pages" }),
    ).toHaveAttribute("aria-busy", "false"),
  );
  if (
    screen.getByLabelText("Inspection scope").getAttribute("aria-expanded") !==
    "true"
  )
    fireEvent.click(screen.getByLabelText("Inspection scope"));
  await screen.findByRole("option", { name: "Project p100" });
  expect(
    screen.queryByRole("option", { name: "Project p000" }),
  ).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Next projects" })).toBeDisabled();
  await select("project:p100");
  expect(mock.read).toHaveBeenCalledWith(
    expect.objectContaining({ kind: "services", project_id: "p100" }),
    "token",
    expect.any(AbortSignal),
  );
  await select("platform");
  expect(screen.getAllByRole("row")).toHaveLength(101);
  click("Next inventory");
  await screen.findByText("n100");
  expect(screen.queryByText("n000")).not.toBeInTheDocument();
  expect(screen.getAllByRole("row")).toHaveLength(2);
  click("Refresh inventory / first page");
  await screen.findByText("n000");
  expect(screen.queryByText("n100")).not.toBeInTheDocument();
});

it("keeps service and placement cursors independent and refresh resets both", async () => {
  const mock = api();
  await connect(mock);
  await select("project:p000");
  click("Next services");
  await screen.findByText("Service s100");
  expect(screen.getByText("a000")).toBeVisible();
  click("Next placements");
  await screen.findByText("a100");
  expect(screen.getByText("Service s100")).toBeVisible();
  expect(mock.read).toHaveBeenCalledWith(
    expect.objectContaining({ kind: "services", after: "s099" }),
    "token",
    expect.any(AbortSignal),
  );
  expect(mock.read).toHaveBeenCalledWith(
    expect.objectContaining({ kind: "placements", after: "a099" }),
    "token",
    expect.any(AbortSignal),
  );
  click("Refresh view");
  await screen.findByText("Service s000");
  expect(screen.getByText("a000")).toBeVisible();
  expect(screen.queryByText("a100")).not.toBeInTheDocument();
  expect(screen.queryByText("Service s100")).not.toBeInTheDocument();
});

it("retains selected project identity when the project selector moves to another page", async () => {
  const mock = api();
  await connect(mock);
  await select("project:p000");
  click("Next projects");
  await waitFor(() =>
    expect(
      screen.getByRole("navigation", { name: "Projects pages" }),
    ).toHaveAttribute("aria-busy", "false"),
  );
  if (
    screen.getByLabelText("Inspection scope").getAttribute("aria-expanded") !==
    "true"
  )
    fireEvent.click(screen.getByLabelText("Inspection scope"));
  await screen.findByRole("option", { name: "Project p100" });
  expect(screen.getByLabelText("Inspection scope")).toHaveValue("project:p000");
  expect(
    screen.getByRole("option", { name: /Project p000 \(selected/ }),
  ).toBeInTheDocument();
  expect(screen.getByText("Service s000")).toBeVisible();
});

it.each(["logout", "scope"])(
  "aborts pagination and ignores late results after %s",
  async (action) => {
    const mock = api();
    await connect(mock);
    await select("project:p000");
    let resolve!: (value: unknown) => void;
    let oldSignal!: AbortSignal;
    mock.read.mockImplementationOnce((_q, _token, signal) => {
      oldSignal = signal;
      return new Promise((r) => {
        resolve = r;
      });
    });
    click("Next services");
    expect(
      screen.getByRole("button", { name: "Next placements" }),
    ).toBeDisabled();
    if (action === "logout") click("Disconnect");
    else await select("platform");
    expect(oldSignal.aborted).toBe(true);
    await act(async () =>
      resolve({ rows: [services[100]], next: null, partial: false }),
    );
    expect(screen.queryByText("Service s100")).not.toBeInTheDocument();
    expect(screen.queryByText("Service s000")).not.toBeInTheDocument();
  },
);

it.each(["projects", "services", "placements", "inventory"])(
  "clears all scoped data when %s pagination is denied",
  async (name) => {
    const mock = api();
    await connect(mock);
    await select(name === "inventory" ? "platform" : "project:p000");
    mock.read.mockRejectedValueOnce(
      new ControllerError("denied", "Access denied."),
    );
    click(`Next ${name}`);
    await screen.findByLabelText("Access token");
    expect(
      screen.queryByLabelText("Controller observations"),
    ).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Inspection scope")).not.toBeInTheDocument();
  },
);

it("keeps the previous page and retry cursor after a malformed response", async () => {
  const mock = api();
  await connect(mock);
  await select("project:p000");
  mock.read.mockResolvedValueOnce({
    rows: [services[99]],
    next: "s099",
    partial: true,
  });
  click("Next services");
  await screen.findByRole("alert");
  expect(screen.getByText("Service s000")).toBeVisible();
  expect(
    within(
      screen.getByRole("navigation", { name: "Services pages" }),
    ).getByRole("status"),
  ).toHaveTextContent("More records are available");
  click("Next services");
  await screen.findByText("Service s100");
});

it.each([
  { rows: [], next: "p001", partial: true },
  { rows: [projects[1]], next: null, partial: true },
  { rows: [projects[1]], next: "p001", partial: false },
  { rows: [projects[1]], next: "p002", partial: true },
  { rows: [projects[1], projects[1]], next: null, partial: false },
  { rows: [projects[2], projects[1]], next: null, partial: false },
  { rows: [projects[0]], next: null, partial: false },
])("rejects invalid cursor/partial/order contract %#", (value) => {
  expect(() => parseControllerPage(projectSchema, value, "p000")).toThrow();
});

it.each(["", "has space", "é", "a/b", "a\n", "a".repeat(257)])(
  "rejects malformed row IDs and cursors %j",
  (id) => {
    expect(() =>
      parseControllerPage(
        projectSchema,
        { rows: [{ id, name: "Display" }], next: null, partial: false },
        null,
      ),
    ).toThrow();
    expect(() =>
      parseControllerPage(
        projectSchema,
        { rows: [projects[0]], next: id, partial: true },
        null,
      ),
    ).toThrow();
  },
);
it("preserves Unicode display names and authenticated actor names", () => {
  expect(
    projectSchema.parse({ id: "valid-id:1", name: "Équipe 日本" }).name,
  ).toBe("Équipe 日本");
  expect(
    sessionSchema.parse({ actor: "Ålice 日本", platform_admin: false }).actor,
  ).toBe("Ålice 日本");
});

it("does not hide a late credential denial behind a sibling refresh failure", async () => {
  const mock = api();
  await connect(mock);
  await select("project:p000");
  let deny!: (error: unknown) => void;
  mock.read.mockRejectedValueOnce(
    new ControllerError("unavailable", "Transient failure"),
  );
  mock.read.mockImplementationOnce(
    () =>
      new Promise((_resolve, reject) => {
        deny = reject;
      }),
  );
  click("Refresh view");
  await screen.findByRole("alert");
  expect(screen.getByText("Service s000")).toBeVisible();
  await act(async () => deny(new ControllerError("denied", "Access revoked")));
  expect(screen.getByLabelText("Access token")).toBeVisible();
  expect(screen.queryByText("Service s000")).not.toBeInTheDocument();
});

it("moves keyboard focus to the updated page summary and to errors", async () => {
  const mock = api();
  await connect(mock);
  expect(screen.getByLabelText("Inspection scope")).toHaveFocus();
  await select("project:p000");
  click("Refresh view");
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Refresh view" })).toHaveFocus(),
  );
  click("Next services");
  await screen.findByText("Service s100");
  await waitFor(() =>
    expect(
      within(
        screen.getByRole("navigation", { name: "Services pages" }),
      ).getByRole("status"),
    ).toHaveFocus(),
  );
  mock.read.mockRejectedValueOnce(
    new ControllerError("unavailable", "Test unavailable"),
  );
  click("Next placements");
  expect(await screen.findByRole("alert")).toHaveFocus();
  click("Disconnect");
  expect(screen.getByLabelText("Access token")).toHaveFocus();
});
it("resets the project cursor on refresh and ignores an old denied request after reconnection", async () => {
  const mock = api();
  await connect(mock);
  click("Next projects");
  await waitFor(() =>
    expect(
      screen.getByRole("navigation", { name: "Projects pages" }),
    ).toHaveAttribute("aria-busy", "false"),
  );
  if (
    screen.getByLabelText("Inspection scope").getAttribute("aria-expanded") !==
    "true"
  )
    fireEvent.click(screen.getByLabelText("Inspection scope"));
  await screen.findByRole("option", { name: "Project p100" });
  click("Refresh projects / first page");
  await waitFor(() =>
    expect(
      screen.getByRole("navigation", { name: "Projects pages" }),
    ).toHaveAttribute("aria-busy", "false"),
  );
  if (
    screen.getByLabelText("Inspection scope").getAttribute("aria-expanded") !==
    "true"
  )
    fireEvent.click(screen.getByLabelText("Inspection scope"));
  await screen.findByRole("option", { name: "Project p000" });
  expect(
    screen.queryByRole("option", { name: "Project p100" }),
  ).not.toBeInTheDocument();
  let reject!: (error: unknown) => void;
  let signal!: AbortSignal;
  mock.read.mockImplementationOnce((_q, _token, s) => {
    signal = s;
    return new Promise((_resolve, r) => {
      reject = r;
    });
  });
  click("Next projects");
  click("Disconnect");
  fireEvent.change(screen.getByLabelText("Access token"), {
    target: { value: "new-token" },
  });
  click("Connect");
  await screen.findByText("alice");
  expect(signal.aborted).toBe(true);
  await act(async () =>
    reject(new ControllerError("denied", "Expired old identity")),
  );
  expect(screen.getByText("alice")).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});
