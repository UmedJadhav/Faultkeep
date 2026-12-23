import { useEffect, useState } from "react";
import App from "./App";
import ControllerApp from "./ControllerApp";
import type { DataAdapter } from "./data";
import type { ControllerAdapter } from "./controller-data";

const isController = () => location.hash === "#controller";

export function Workspace({
  localAdapter,
  authenticatedAdapter,
}: {
  localAdapter?: DataAdapter;
  authenticatedAdapter?: ControllerAdapter;
}) {
  const [controller, setController] = useState(isController);
  useEffect(() => {
    const update = () => setController(isController());
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  // Unmount on mode changes: each workspace owns and cancels its requests,
  // and the authenticated workspace clears its memory-only token on unmount.
  return controller ? (
    <ControllerApp adapter={authenticatedAdapter} />
  ) : (
    <App adapter={localAdapter} />
  );
}
