import { expect, it, vi } from "vitest";
import fixture from "./demo-fixture.json";

it("initializes production schemas and validates without attempting dynamic Function compilation", async () => {
  vi.resetModules();
  const blocked = vi.fn(function () {
    throw new EvalError("Dynamic compilation is blocked by script-src self");
  });
  vi.stubGlobal("Function", blocked);
  try {
    // Follow the same dependency graph as main.tsx, including local controls.
    await import("./Workspace");
    await import("./ControllerInspection");
    const { z } = await import("./schema");
    const { parseFleet } = await import("./data");
    const { sessionSchema, projectSchema, parseControllerPage } =
      await import("./controller-data");
    const checks = {
      jitless: z.config().jitless,
      assets: parseFleet(fixture).assets.length,
      session: sessionSchema.parse({
        actor: "csp-test",
        platform_admin: false,
      }),
      page: parseControllerPage(
        projectSchema,
        { rows: [{ id: "p1", name: "Project" }], next: null, partial: false },
        null,
      ),
      invalid: sessionSchema.safeParse({ actor: 42, platform_admin: false })
        .success,
    };
    // Restore the global before assertion/DOM tooling can use it itself.
    vi.unstubAllGlobals();
    expect(checks.jitless).toBe(true);
    expect(checks.assets).toBe(6);
    expect(checks.session.actor).toBe("csp-test");
    expect(checks.page.rows[0].id).toBe("p1");
    expect(checks.invalid).toBe(false);
    expect(blocked).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});
