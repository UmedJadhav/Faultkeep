import { useEffect, useRef, useState } from "react";
import { Select } from "./Select";
import { usePageVisible } from "./usePageVisible";
import { ControllerError, type ControllerAdapter } from "./controller-data";
import {
  freshness,
  manifestQuery,
  parseManifest,
  parseRecords,
  recordsQuery,
  sectionNames,
} from "./controller-inspection-data";
import type {
  InspectionManifest,
  InspectionPage,
  InspectionSection,
  InspectionTarget,
} from "./controller-inspection-data";

function display(value: unknown): string {
  if (value === null || value === undefined) return "Unavailable";
  if (Array.isArray(value))
    return value.length ? value.join(", ") : "None in this observation";
  if (typeof value === "object")
    return Object.entries(value)
      .map(([k, v]) => `${k.replaceAll("_", " ")}: ${display(v)}`)
      .join(" · ");
  return String(value);
}
export function ControllerInspection({
  target,
  adapter,
  token,
  onDenied,
  onClose,
}: {
  target: InspectionTarget;
  adapter: ControllerAdapter;
  token: string;
  onDenied: (error: ControllerError) => void;
  onClose: () => void;
}) {
  const [manifest, setManifest] = useState<InspectionManifest | null>(null);
  const [page, setPage] = useState<InspectionPage | null>(null);
  const [section, setSection] = useState<InspectionSection>("processes");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [expired, setExpired] = useState(false);
  const visible = usePageVisible();
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!visible) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 30000);
    return () => window.clearInterval(timer);
  }, [visible]);
  const pending = useRef<AbortController | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const alert = useRef<HTMLParagraphElement>(null);
  const pageSummary = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (page) pageSummary.current?.focus();
  }, [page]);
  useEffect(() => {
    if (error) alert.current?.focus();
  }, [error]);
  const denial = useRef(onDenied);
  denial.current = onDenied;
  function start() {
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError("");
    return request;
  }
  function fail(error: unknown, signal: AbortSignal) {
    if (signal.aborted) return;
    if (error instanceof ControllerError && error.kind === "denied") {
      setManifest(null);
      setPage(null);
      denial.current(error);
      return;
    }
    if (error instanceof ControllerError && error.kind === "expired")
      setExpired(true);
    setError(
      error instanceof ControllerError
        ? error.message
        : "The inspection response could not be verified.",
    );
  }
  async function refresh() {
    const request = start();
    setManifest(null);
    setPage(null);
    setExpired(false);
    setSection("processes");
    try {
      const result = parseManifest(
        await adapter.read(manifestQuery(target), token, request.signal),
        target,
      );
      if (!request.signal.aborted) setManifest(result);
    } catch (error) {
      fail(error, request.signal);
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }
  useEffect(() => {
    heading.current?.focus();
    void refresh();
    return () => pending.current?.abort();
  }, [target, adapter, token]); // Parent remounts on identity/scope change.
  async function records(
    selected: InspectionSection,
    after: string | null = null,
  ) {
    if (!manifest?.observation || expired) return;
    const descriptor =
      manifest.sections[selected as keyof typeof manifest.sections];
    if (!descriptor || descriptor.availability !== "available") return;
    const request = start();
    if (selected !== section) setPage(null);
    setSection(selected);
    const observation = manifest.observation.id;
    try {
      const result = parseRecords(
        await adapter.read(
          recordsQuery(target, observation, selected, after),
          token,
          request.signal,
        ),
        target,
        observation,
        selected,
        after,
      );
      if (!request.signal.aborted) setPage(result);
    } catch (error) {
      fail(error, request.signal);
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }
  const sections = manifest
    ? sectionNames.filter((s) => Object.hasOwn(manifest.sections, s))
    : [];
  const observation = manifest?.observation;
  const isRecentCompleteObservation =
    manifest !== null &&
    observation != null &&
    observation.authority_status === "current" &&
    observation.collection_status === "complete" &&
    freshness(manifest, now) === "Recent sample";
  const tone =
    error || expired
      ? "critical"
      : isRecentCompleteObservation
        ? "ready"
        : "warning";
  const statusLabel = manifest
    ? manifest.availability === "unavailable"
      ? "Inspection unavailable"
      : [freshness(manifest, now), observation?.authority_status, "authority", observation?.collection_status, "collection"].filter(Boolean).join(" · ")
    : busy
      ? "Reading inspection"
      : error
        ? "Inspection could not be verified"
        : "Inspection status unavailable";
  return (
    <section
      className="panel controller-inspection"
      aria-label="Inspection details"
      aria-busy={busy}
    >
      <div className="controller-controls controller-inspection-heading">
        <h2 tabIndex={-1} ref={heading}>
          {target.kind === "platform_asset"
            ? "Platform asset inspection"
            : "Placement execution evidence"}
        </h2>
        <button onClick={onClose}>Close inspection</button>
      </div>
      <button disabled={busy} onClick={() => void refresh()}>
        Refresh inspection
      </button>
      {busy && <p role="status">Reading inspection…</p>}
      {error && (
        <p role="alert" tabIndex={-1} ref={alert}>
          {error}{" "}
          {expired
            ? "Retained evidence is outdated; refresh before reading more pages."
            : "No new evidence has been accepted by this view."}
        </p>
      )}
      {manifest && (
        <>
          <div className="controller-inspection-status" data-tone={tone}>
            <span className="controller-state" role="status">{statusLabel}</span>
            {manifest.reason && <span>{manifest.reason.replaceAll("_", " ")}</span>}
            {observation && (
              <span className="controller-status-context">
                {observation.authority_status} authority · {observation.collection_status} collection
              </span>
            )}
          </div>
          {manifest.observation && (
            <>
            <dl className="controller-observation-ledger" aria-label="Observation provenance">
              <div><dt>Evidence source</dt><dd>{manifest.observation.source_kind.replaceAll("_", " ")}</dd></div>
              <div><dt>Collected at</dt><dd>{manifest.observation.collected_at_ms === null ? "Unknown" : new Date(manifest.observation.collected_at_ms).toISOString()}</dd></div>
              <div><dt>Accepted by controller</dt><dd>{manifest.observation.reported_at_ms === null ? "Unavailable" : new Date(manifest.observation.reported_at_ms).toISOString()}</dd></div>
              <div><dt>Time quality</dt><dd>{manifest.observation.time_quality.replaceAll("_", " ")}</dd></div>
            </dl>
            <p className="controller-scope-note">
              Collection time describes the evidence source. Controller acceptance
              time records receipt and is not measurement time.
            </p>
            </>
          )}
          <dl className="inspection-fields">
            {Object.entries(manifest.subject).map(([key, value]) => (
              <div key={key}>
                <dt>
                  {(
                    {
                      address: "Current enrolled advertised address",
                      os: "Agent runtime OS family",
                      zone: "Operator-declared zone",
                      asset_kind: "Operator-declared asset kind",
                    } as Record<string, string>
                  )[key] ?? key.replaceAll("_", " ")}
                </dt>
                <dd>{display(value)}</dd>
              </div>
            ))}
          </dl>
          {target.kind === "platform_asset" && (
            <p className="controller-scope-note">
              The advertised address comes from current authenticated enrollment
              or heartbeat metadata. OS family, zone and asset kind come from
              the retained observation and may belong to an older session. OS
              family does not identify the host distribution.
            </p>
          )}
          {target.kind === "project_placement" && (
            <p className="controller-scope-note">
              Execution evidence does not establish continuous liveness. Host
              and platform plugin information is outside this project view.
            </p>
          )}
          <ul>
            {sections.map((s) => {
              const detail =
                manifest.sections[s as keyof typeof manifest.sections];
              return (
                <li key={s}>
                  {s}: {detail.availability} · {detail.coverage} coverage
                  {detail.reason
                    ? ` · ${detail.reason.replaceAll("_", " ")}`
                    : ""}
                </li>
              );
            })}
          </ul>
          {manifest.availability === "available" && (
            <>
              <Select
                aria-label="Inspection section"
                value={section}
                disabled={busy || expired}
                onChange={(e) =>
                  void records(e.target.value as InspectionSection)
                }
              >
                {sections.map((s) => (
                  <option
                    key={s}
                    value={s}
                    disabled={
                      manifest.sections[s as keyof typeof manifest.sections]
                        .availability !== "available"
                    }
                  >
                    {s}
                  </option>
                ))}
              </Select>
              <button
                disabled={
                  busy ||
                  expired ||
                  manifest.sections[section as keyof typeof manifest.sections]
                    ?.availability !== "available"
                }
                onClick={() => void records(section)}
              >
                Load {section} / first page
              </button>
            </>
          )}
          {page && (
            <>
              <p role="status" tabIndex={-1} ref={pageSummary}>
                {page.rows.length} {section} on this page · {page.coverage}{" "}
                coverage · {page.authority_status} authority.{" "}
                {page.after && "Earlier records are not shown. "}
                {page.partial ? "More records available." : "End of list."}
              </p>
              <div className="inspection-records">
                {page.rows.map((row) => (
                  <details key={row.id}>
                    <summary>
                      {"name" in row
                        ? row.name
                        : "plugin_id" in row
                          ? row.plugin_id
                          : row.id}{" "}
                      · {"state" in row ? row.state : row.id}
                    </summary>
                    <dl className="inspection-fields">
                      {Object.entries(row).map(([key, value]) => (
                        <div key={key}>
                          <dt>{key.replaceAll("_", " ")}</dt>
                          <dd>{display(value)}</dd>
                        </div>
                      ))}
                    </dl>
                  </details>
                ))}
              </div>
              <button
                disabled={busy || expired || !page.next}
                onClick={() => void records(section, page.next)}
              >
                Next {section}
              </button>
            </>
          )}
        </>
      )}
    </section>
  );
}
