import { Select } from "./Select";
import type { BusinessRequest } from "./LocalRequestLab";
import { DeferredPanel } from "./DeferredPanel";
import { lazy, useEffect, useRef, useState } from "react";
import { z } from "./schema";

const LocalApplicationPanels = lazy(() => import("./LocalApplicationPanels"));

const profiles = [
  "steady",
  "burst",
  "latency",
  "errors",
  "recovery",
  "paused",
] as const;
const profileGuide: Record<
  (typeof profiles)[number],
  { title: string; detail: string; watch: string }
> = {
  steady: {
    title: "Everyday traffic",
    detail:
      "A varying mix of catalogue reads and SQLite checkouts, without injected faults.",
    watch: "Watch completed requests, cache hits and committed orders.",
  },
  burst: {
    title: "Demand surge",
    detail:
      "Raise the generator target while keeping the same real application and request mix.",
    watch:
      "Compare achieved throughput and process CPU; the target is not a measured rate.",
  },
  latency: {
    title: "Slow responses",
    detail:
      "Deliberately add 75–250 ms of handler delay to this local application.",
    watch:
      "Watch measured handler p50/p95. The serial client may complete fewer requests.",
  },
  errors: {
    title: "Failed requests",
    detail: "Deliberately return HTTP 503 for every fifth business request.",
    watch: "Watch the rolling error ratio and failed request counter.",
  },
  recovery: {
    title: "Recovery",
    detail: "Remove injected faults and return to a lower traffic target.",
    watch:
      "Rolling measurements may still include earlier failures until their ten-second window expires.",
  },
  paused: {
    title: "Pause the generator",
    detail:
      "Stop generated traffic, leaving the application available to direct callers.",
    watch:
      "Rolling throughput settles as prior requests age out; cumulative counters do not reset.",
  },
};
const configuration = z.object({
  profile: z.enum(profiles),
  requests_per_second_target: z.number().min(0).max(20),
  max_rps: z.number().min(0).max(20),
  fault_injection: z.boolean(),
});
const lifecycleSchema = z.object({
  restart_pending: z.boolean(),
  restarts: z.number().int().min(0).max(5),
  restart_limit: z.literal(5),
});
const metadata = z.object({
  kind: z.literal("measured-local-demo"),
  faultkeep_managed: z.literal(false),
  configuration,
  history_available: z.boolean().optional(),
  manual_requests_available: z.boolean().optional(),
  orders_available: z.boolean().optional(),
  lifecycle: lifecycleSchema.nullish(),
});
async function request(
  path: string,
  controller: AbortController,
  operation?: string | { restart: true } | BusinessRequest,
) {
  const response = await fetch(path, {
    signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]),
    headers: {
      Accept: "application/json",
      ...(operation ? { "Content-Type": "application/json" } : {}),
    },
    ...(operation
      ? {
          method: "POST",
          body: JSON.stringify(
            typeof operation === "string" ? { profile: operation } : operation,
          ),
        }
      : {}),
    redirect: "error",
  });
  if (!response.ok)
    throw new Error(`Local workload service returned HTTP ${response.status}.`);
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Empty workload response.");
  let bytes = 0,
    body = "";
  const decoder = new TextDecoder();
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > 65536) throw new Error("Workload response exceeds 64 KiB.");
      body += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(body + decoder.decode());
  } catch (error) {
    await reader.cancel();
    throw error;
  }
}

const loadHistory = (controller: AbortController) =>
  request("/api/local-demo/history", controller);
const loadOrders = (controller: AbortController) =>
  request("/api/local-demo/orders", controller);
const sendBusinessRequest = (
  controller: AbortController,
  payload: BusinessRequest,
) => request("/api/local-demo/request", controller, payload);

export function LocalDemoControls() {
  const [historyAvailable, setHistoryAvailable] = useState(false);
  const [manualRequestsAvailable, setManualRequestsAvailable] = useState(false);
  const [ordersAvailable, setOrdersAvailable] = useState(false);
  const [config, setConfig] = useState<z.infer<typeof configuration>>();
  const [lifecycle, setLifecycle] = useState<z.infer<
    typeof lifecycleSchema
  > | null>();
  const [restartConfirmed, setRestartConfirmed] = useState(false);
  const [choice, setChoice] = useState<(typeof profiles)[number]>("steady");
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const [revision, setRevision] = useState(0);
  const active = useRef<AbortController | null>(null);
  const loopback = location.hostname === "127.0.0.1";
  useEffect(() => {
    if (!loopback) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    request("/api/local-demo", controller)
      .then((raw) => {
        const data = metadata.parse(raw);
        if (!controller.signal.aborted) {
          setConfig(data.configuration);
          setHistoryAvailable(data.history_available === true);
          setManualRequestsAvailable(data.manual_requests_available === true);
          setOrdersAvailable(data.orders_available === true);
          setLifecycle(data.lifecycle);
          setChoice(data.configuration.profile);
        }
      })
      .catch((e) => {
        if (!controller.signal.aborted) {
          setConfig(undefined);
          setError(
            e instanceof Error ? e.message : "Workload controls unavailable.",
          );
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          active.current = null;
          setBusy(false);
        }
      });
    return () => {
      controller.abort();
      active.current?.abort();
    };
  }, [loopback, revision]);
  async function apply(restart = false) {
    if (!config || active.current || lifecycle?.restart_pending) return;
    if (
      restart &&
      (!restartConfirmed ||
        !lifecycle ||
        lifecycle.restarts >= lifecycle.restart_limit)
    )
      return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    try {
      await request(
        restart ? "/api/local-demo/restart" : "/api/local-demo/profile",
        controller,
        restart ? { restart: true } : choice,
      );
      if (!controller.signal.aborted) {
        setRestartConfirmed(false);
        setRevision((v) => v + 1);
      }
    } catch (e) {
      if (!controller.signal.aborted) {
        setError(
          (e instanceof Error ? e.message : "Request failed.") +
            " The workload may have changed; reload its status before retrying.",
        );
        setConfig(undefined);
      }
    } finally {
      if (!controller.signal.aborted) {
        active.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <section
      className="local-demo-controls"
      aria-label="Controlled local workload"
    >
      <div>
        <span className="eyebrow">MEASURED / LOCAL APPLICATION</span>
        <h2>Watch real requests change the signal</h2>
        <p>
          HTTP traffic, SQLite orders and cache activity in the local demo
          application. These processes are supervised by the demo launcher, not
          managed by Faultkeep.
        </p>
      </div>
      {loopback ? (
        <>
          {busy && !config && (
            <div
              className="workload-loading"
              aria-label="Loading workload controls"
              aria-busy="true"
            >
              <span className="skeleton-bar" aria-hidden="true" />
              <span className="skeleton-bar" aria-hidden="true" />
              <span>Connecting to the local application…</span>
            </div>
          )}
          <div className="workload-actions">
            <label>
              Workload profile
              <Select
                aria-label="Local workload profile"
                value={choice}
                disabled={busy || !config || lifecycle?.restart_pending}
                onChange={(e) => setChoice(e.target.value as typeof choice)}
              >
                {profiles.map((p) => (
                  <option key={p} value={p}>
                    {p === "latency"
                      ? "Injected latency"
                      : p === "errors"
                        ? "Injected HTTP errors"
                        : p === "paused"
                          ? "Pause traffic"
                          : p}
                  </option>
                ))}
              </Select>
            </label>
            <button
              disabled={
                busy ||
                !config ||
                lifecycle?.restart_pending ||
                choice === config.profile
              }
              onClick={() => apply()}
            >
              {busy ? "Contacting local app…" : "Apply local workload"}
            </button>
            <button disabled={busy} onClick={() => setRevision((v) => v + 1)}>
              Reload workload status
            </button>
          </div>
          {config && (
            <div
              className="workload-guide"
              aria-label="Selected workload preview"
              aria-live="polite"
            >
              <div className="workload-guide-heading">
                <strong>{profileGuide[choice].title}</strong>
                <span className="workload-choice-state">
                  {choice === config.profile
                    ? "Confirmed profile"
                    : "Preview · not applied"}
                </span>
              </div>
              <p>{profileGuide[choice].detail}</p>
              <small>{profileGuide[choice].watch}</small>
            </div>
          )}
          {config && (
            <p role="status">
              Active: {config.profile} · target{" "}
              {config.requests_per_second_target.toFixed(1)} requests/s at last
              status refresh · generator ceiling {config.max_rps} requests/s
              {config.fault_injection ? " · deliberate fault injection" : ""}.
              Enable snapshot auto-refresh below to observe new samples.
            </p>
          )}
          {lifecycle && (
            <details className="workload-guide">
              <summary>
                Application lifecycle · {lifecycle.restarts}/
                {lifecycle.restart_limit} restarts used
              </summary>
              <p>
                Restart only the local application. SQLite orders are retained;
                its cache and session counters reset, metrics receive a new
                instance label, and the workload returns to steady. The traffic
                generator and UI stay running. This is not a Faultkeep rollout.
              </p>
              {lifecycle.restart_pending ? (
                <p>
                  Restart requested. Reload workload status to confirm
                  completion, then refresh the snapshot to inspect the new
                  process.
                </p>
              ) : (
                <>
                  <label>
                    <input
                      type="checkbox"
                      checked={restartConfirmed}
                      disabled={
                        busy ||
                        !config ||
                        lifecycle.restarts >= lifecycle.restart_limit
                      }
                      onChange={(e) => setRestartConfirmed(e.target.checked)}
                    />{" "}
                    I understand the local application's session counters will
                    reset
                  </label>
                  <div className="workload-actions">
                    <button
                      disabled={
                        busy ||
                        !config ||
                        !restartConfirmed ||
                        lifecycle.restarts >= lifecycle.restart_limit
                      }
                      onClick={() => apply(true)}
                    >
                      Restart local application
                    </button>
                  </div>
                </>
              )}
            </details>
          )}
          {(historyAvailable || manualRequestsAvailable || ordersAvailable) && (
            <DeferredPanel label="local application panels">
              <LocalApplicationPanels
                history={historyAvailable}
                requests={manualRequestsAvailable}
                orders={ordersAvailable}
                loadOrders={loadOrders}
                load={loadHistory}
                send={sendBusinessRequest}
              />
            </DeferredPanel>
          )}
          {error && <p role="alert">{error}</p>}
          <small>
            Choosing latency or errors deliberately affects only this local
            application. Pausing traffic leaves the application running. No
            measured history is inferred.
          </small>
        </>
      ) : (
        <p>
          Workload controls are available only through the loopback demo
          launcher.
        </p>
      )}
    </section>
  );
}
