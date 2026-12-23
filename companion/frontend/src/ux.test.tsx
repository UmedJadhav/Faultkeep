import { selectOption } from "./test-select";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it } from "vitest";
import App from "./App";
import { parseFleet } from "./data";
import fixture from "./demo-fixture.json";
const fleet = parseFleet(fixture),
  adapter = { load: async () => structuredClone(fleet) };
beforeEach(() => {
  location.hash = "#overview";
  HTMLDialogElement.prototype.showModal = function () {
    this.setAttribute("open", "");
  };
  HTMLDialogElement.prototype.close = function () {
    this.removeAttribute("open");
  };
});
it("starts with a clear task and routes attention to a reversible inventory filter", async () => {
  render(<App adapter={adapter} />);
  await screen.findByRole("heading", { name: "What would you like to check?" });
  expect(screen.queryByLabelText("Demo scenario")).not.toBeInTheDocument();
  await userEvent.click(
    screen.getByRole("button", { name: /Review what needs attention/ }),
  );
  fireEvent(window, new HashChangeEvent("hashchange"));
  await screen.findByText("3 of 6 assets");
  expect(screen.getByLabelText("Asset type")).not.toBeVisible();
  await userEvent.click(
    screen.getByRole("button", { name: "Remove View: Needs attention filter" }),
  );
  expect(screen.getByText("6 of 6 assets")).toBeVisible();
});
it("exits a simulation in one action and restores original fixture state", async () => {
  render(<App adapter={adapter} />);
  await screen.findByRole("button", { name: "Try a guided demo" });
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Try a guided demo" }));
  await selectOption(screen.getByLabelText("Demo scenario"), "rollout");
  await user.click(
    screen.getByRole("button", { name: "4 Generation converged" }),
  );
  await user.click(screen.getByRole("button", { name: "Hide demo controls" }));
  expect(
    screen.getByText("Simulation: Follow a rollout · step 4 of 4"),
  ).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Exit simulation" }));
  expect(screen.queryByText(/Simulation: Follow/)).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Demo scenario")).not.toBeInTheDocument();
  expect(screen.getByText("Plugin generation mismatch")).toBeVisible();
});
it("explains asset state and links to the relevant evidence", async () => {
  location.hash = "#assets/atlas-bm-02";
  render(<App adapter={adapter} />);
  await screen.findByText("A plugin is catching up to the requested version");
  expect(
    screen.getByRole("link", { name: "Review plugin state" }),
  ).toHaveAttribute("href", "#assets/atlas-bm-02/plugins");
});
it("mounts only one chart investigation at a time", async () => {
  location.hash = "#observability";
  render(<App adapter={adapter} />);
  await screen.findByRole("heading", { name: "Metric explorer" });
  expect(
    screen.queryByRole("group", {
      name: "Process CPU and resident memory scatterplot",
    }),
  ).not.toBeInTheDocument();
  await userEvent.click(
    screen.getByRole("button", { name: /^Process resources/ }),
  );
  expect(
    screen.getByRole("group", {
      name: "Process CPU and resident memory scatterplot",
    }),
  ).toBeVisible();
  expect(
    screen.queryByRole("group", {
      name: "Host CPU utilization comparison chart",
    }),
  ).not.toBeInTheDocument();
});
it("offers plain-language help and immediate refresh feedback", async () => {
  render(<App adapter={adapter} />);
  await screen.findByRole("button", { name: "Try a guided demo" });
  const user = userEvent.setup();
  await user.click(
    screen.getByRole("button", { name: "Help and terminology" }),
  );
  const help = screen.getByRole("dialog", {
    name: "A quick guide to your fleet",
  });
  expect(within(help).getByText("Not measured")).toBeVisible();
  await user.click(within(help).getByRole("button", { name: "Close about" }));
  await user.click(screen.getByRole("button", { name: "Refresh snapshot" }));
  expect(
    await screen.findByText("Snapshot refreshed. The demo clock stays fixed."),
  ).toBeVisible();
  await user.click(
    screen.getByRole("button", { name: "Dismiss refresh message" }),
  );
  expect(
    screen.queryByText("Snapshot refreshed. The demo clock stays fixed."),
  ).not.toBeInTheDocument();
});
