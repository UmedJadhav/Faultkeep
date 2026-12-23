import React, { useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import ControllerApp from "../src/ControllerApp";
import { ControllerError } from "../src/controller-data";
import type { ControllerAdapter } from "../src/controller-data";
import "../src/style.css";

function Harness() {
  const mode = useRef("normal");
  const [reduced, setReduced] = useState(false);
  const adapter = useMemo<ControllerAdapter>(
    () => ({
      async read(query, _token, signal) {
        const chosen = mode.current;
        await new Promise<void>((resolve, reject) => {
          const abort = () => {
            clearTimeout(timer);
            reject(new DOMException("Cancelled", "AbortError"));
          };
          const timer = setTimeout(
            () => {
              signal.removeEventListener("abort", abort);
              resolve();
            },
            chosen === "slow" ? 3000 : 150,
          );
          signal.addEventListener("abort", abort, { once: true });
          if (signal.aborted) abort();
        });
        if (chosen === "error")
          throw new ControllerError(
            "unavailable",
            "Fictional test: source unavailable.",
          );
        if (chosen === "denied")
          throw new ControllerError(
            "denied",
            "Fictional test: credentials denied. Scoped records cleared.",
          );
        if (query.kind === "session")
          return { actor: "Test observer · Équipe 日本", platform_admin: true };
        const rows = Array.from({ length: 7 }, (_, i) => {
          const id = `item-${String(i).padStart(3, "0")}`;
          const name = `${i === 0 ? "Équipe 日本 — très longue désignation de projet pour vérifier le retour à la ligne et l’accessibilité" : "Fictional project"} ${i}`;
          if (query.kind === "projects") return { id, name };
          if (query.kind === "services")
            return {
              id,
              name: `Fictional service ${i} — 日本`,
              desired_generation: "4",
              observed_generation: "3",
              desired_replicas: 3,
              assigned_replicas: 2,
              ready_replicas: 1,
              observed_at_ms: null,
            };
          if (query.kind === "placements")
            return {
              id,
              service_id: `fictional-service-${i}`,
              revision_id: "fictional-revision-v4",
              replica_ordinal: i,
              generation: "4",
            };
          return {
            id,
            state: "ready",
            agent_version: "fictional-version",
            observed_at_ms: null,
          };
        }).filter((row) => row.id > (query.after ?? ""));
        const page = rows.slice(0, 3);
        return {
          rows: page,
          next: rows.length > 3 ? page.at(-1)!.id : null,
          partial: rows.length > 3,
        };
      },
    }),
    [],
  );
  return (
    <div data-test-reduced-motion={reduced}>
      <aside
        style={{
          padding: 16,
          background: "#fff0c2",
          color: "#302600",
          borderBottom: "2px solid #aa7600",
        }}
      >
        <strong>
          FICTIONAL UI TEST — inactive draft, no backend or credentials
        </strong>
        <p>
          Enter any dummy token. Three fictional rows per page. This harness is
          not part of the production build.
        </p>
        <label>
          Simulated response{" "}
          <select
            onChange={(e) => {
              mode.current = e.target.value;
            }}
            defaultValue="normal"
          >
            <option value="normal">Normal</option>
            <option value="slow">Slow (3 seconds)</option>
            <option value="error">Unavailable</option>
            <option value="denied">Denied</option>
          </select>
        </label>
        <label>
          <input
            type="checkbox"
            checked={reduced}
            onChange={(e) => setReduced(e.target.checked)}
          />
          Test reduced motion (CSS override; not OS preference)
        </label>
      </aside>
      {reduced && (
        <style>{`[data-test-reduced-motion="true"] *,[data-test-reduced-motion="true"] *::before,[data-test-reduced-motion="true"] *::after {animation:none!important;transition:none!important;scroll-behavior:auto!important;}`}</style>
      )}
      <ControllerApp adapter={adapter} />
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<Harness />);
