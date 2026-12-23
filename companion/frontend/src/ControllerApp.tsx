import { Select } from "./Select";
import type { InspectionTarget } from "./controller-inspection-data";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import "./ControllerApp.css";
import {
  controllerAdapter,
  ControllerError,
  nodeSchema,
  parseControllerPage,
  placementSchema,
  projectSchema,
  serviceSchema,
  sessionSchema,
} from "./controller-data";
import type {
  ControllerAdapter,
  InventoryNode,
  Placement,
  Project,
  Service,
  Session,
  ControllerPage,
  Query,
} from "./controller-data";

type View = {
  services: ControllerPage<Service>;
  placements: ControllerPage<Placement>;
  nodes: ControllerPage<InventoryNode>;
};
const ControllerInspection = lazy(() =>
  import("./ControllerInspection").then((module) => ({
    default: module.ControllerInspection,
  })),
);
function emptyPage<T>(): ControllerPage<T> {
  return { rows: [], next: null, partial: false, after: null, received: 0 };
}
function Pages({
  name,
  page,
  busy,
  onPage,
  focus,
}: {
  name: string;
  page: ControllerPage<unknown>;
  busy: boolean;
  onPage: (after: string | null) => void;
  focus: boolean;
}) {
  const status = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (focus) status.current?.focus();
  }, [page, focus]);
  return (
    <nav aria-label={`${name} pages`} aria-busy={busy}>
      <p role="status" tabIndex={-1} ref={status}>
        {page.rows.length} {name.toLowerCase()} on this page.{" "}
        {page.after !== null && "Earlier records are not shown. "}
        {page.partial ? "More records are available." : "End of list."}
      </p>
      <button disabled={busy} onClick={() => onPage(null)}>
        Refresh {name.toLowerCase()} / first page
      </button>
      <button
        disabled={busy || page.next === null}
        onClick={() => onPage(page.next)}
      >
        Next {name.toLowerCase()}
      </button>
      {page.received > 0 && (
        <p>
          Page retrieved {new Date(page.received).toLocaleString()}; this is not
          measurement time.
        </p>
      )}
    </nav>
  );
}
export default function ControllerApp({
  adapter = controllerAdapter,
}: {
  adapter?: ControllerAdapter;
}) {
  const [tokenInput, setTokenInput] = useState("");
  const token = useRef("");
  const pending = useRef<AbortController | null>(null);
  const [session, setSession] = useState<Session | null>(null);
  const [projects, setProjects] = useState<ControllerPage<Project>>(emptyPage);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [scope, setScope] = useState("");
  const [view, setView] = useState<View | null>(null);
  const [inspection, setInspection] = useState<InspectionTarget | null>(null);
  const inspectionTrigger = useRef<HTMLButtonElement | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [focusPage, setFocusPage] = useState("");
  const scopeInput = useRef<HTMLButtonElement>(null);
  const tokenField = useRef<HTMLInputElement>(null);
  const alert = useRef<HTMLDivElement>(null);
  const refreshView = useRef<HTMLButtonElement>(null);
  const needsHttps =
    adapter === controllerAdapter && location.protocol !== "https:";
  useEffect(() => {
    if (focusPage === "overview") refreshView.current?.focus();
  }, [focusPage, view]);
  useEffect(() => {
    if (session) scopeInput.current?.focus();
    else tokenField.current?.focus();
  }, [session]);
  useEffect(() => {
    if (error) alert.current?.focus();
  }, [error]);
  useEffect(
    () => () => {
      pending.current?.abort();
      token.current = "";
    },
    [],
  );
  function clear() {
    setInspection(null);
    pending.current?.abort();
    token.current = "";
    setTokenInput("");
    setSession(null);
    setProjects(emptyPage());
    setSelectedProject(null);
    setScope("");
    setView(null);
    setBusy(false);
    setFocusPage("");
  }
  function failure(error: unknown, signal: AbortSignal) {
    if (signal.aborted) return;
    if (error instanceof ControllerError && error.kind === "denied") clear();
    setError(
      error instanceof ControllerError
        ? error.message
        : "The controller response could not be verified.",
    );
  }
  async function connect(e: React.FormEvent) {
    e.preventDefault();
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    token.current = tokenInput.trim();
    setTokenInput("");
    setBusy(true);
    setError("");
    setView(null);
    try {
      const authenticated = sessionSchema.parse(
        await adapter.read({ kind: "session" }, token.current, request.signal),
      );
      if (request.signal.aborted) return;
      const page = parseControllerPage(
        projectSchema,
        await adapter.read(
          { kind: "projects", after: null, limit: 100 },
          token.current,
          request.signal,
        ),
        null,
      );
      if (request.signal.aborted) return;
      setSession(authenticated);
      setProjects(page);
    } catch (error) {
      failure(error, request.signal);
      if (!request.signal.aborted) token.current = "";
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }
  async function load(next: string, refresh = false) {
    setInspection(null);
    setFocusPage("");
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setScope(next);
    if (!refresh)
      setSelectedProject(
        projects.rows.find((p) => `project:${p.id}` === next) ?? null,
      );
    if (!refresh) setView(null);
    setError("");
    if (!next) {
      setBusy(false);
      return;
    }
    setBusy(true);
    const scopedRead = (query: Query) =>
      adapter
        .read(query, token.current, request.signal)
        .catch((error: unknown) => {
          // A sibling's transient failure must not hide a later credential denial.
          if (error instanceof ControllerError && error.kind === "denied")
            failure(error, request.signal);
          throw error;
        });
    try {
      let value: View;
      if (next === "platform") {
        const nodes = parseControllerPage(
          nodeSchema,
          await adapter.read(
            { kind: "platform_inventory", after: null, limit: 100 },
            token.current,
            request.signal,
          ),
          null,
        );
        value = {
          nodes,
          services: emptyPage(),
          placements: emptyPage(),
        };
      } else {
        const [serviceResult, placementResult] = await Promise.all([
          scopedRead({
            kind: "services",
            project_id: next.slice(8),
            after: null,
            limit: 100,
          }),
          scopedRead({
            kind: "placements",
            project_id: next.slice(8),
            after: null,
            limit: 100,
          }),
        ]);
        const services = parseControllerPage(
            serviceSchema,
            serviceResult,
            null,
          ),
          placements = parseControllerPage(
            placementSchema,
            placementResult,
            null,
          );
        value = {
          services,
          placements,
          nodes: emptyPage(),
        };
      }
      if (!request.signal.aborted) {
        setView(value);
        if (refresh) setFocusPage("overview");
      }
    } catch (error) {
      failure(error, request.signal);
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }
  async function paginate(
    kind: "projects" | "services" | "placements" | "platform_inventory",
    after: string | null,
  ) {
    setInspection(null);
    setFocusPage("");
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setError("");
    try {
      const query =
        kind === "services" || kind === "placements"
          ? { kind, project_id: scope.slice(8), after, limit: 100 }
          : { kind, after, limit: 100 };
      const result = await adapter.read(query, token.current, request.signal);
      if (request.signal.aborted) return;
      if (kind === "projects")
        setProjects(parseControllerPage(projectSchema, result, after));
      else if (kind === "services") {
        const page = parseControllerPage(serviceSchema, result, after);
        setView((old) => old && { ...old, services: page });
      } else if (kind === "placements") {
        const page = parseControllerPage(placementSchema, result, after);
        setView((old) => old && { ...old, placements: page });
      } else {
        const page = parseControllerPage(nodeSchema, result, after);
        setView((old) => old && { ...old, nodes: page });
      }
      setFocusPage(kind);
    } catch (error) {
      failure(error, request.signal);
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }
  return (
    <main className="controller-workspace">
      <header className="controller-masthead">
        <a href="#controller" className="brand">
          faultkeep.
        </a>
        <span className="controller-mode">Authenticated workspace · Read only</span>
        <a className="controller-route-link" href="#overview">Local snapshot inspector</a>
      </header>
      <div className="controller-page-heading">
        <h1>{session ? "Project inspection" : "Connect to your controller"}</h1>
        <p className="controller-intro">
          Platform inventory and project placements have separate access
          boundaries.
        </p>
      </div>
      {error && (
        <div role="alert" className="feedback-error" tabIndex={-1} ref={alert}>
          {error}
          {session &&
            " Previous records are retained; the requested page or refresh failed."}
        </div>
      )}
      {!session ? (
        <form
          onSubmit={connect}
          className="panel controller-login"
          aria-busy={busy}
        >
          <div className="controller-login-heading">
            <h2>Certificate-bound access</h2>
            <span className="controller-state controller-state--neutral">
              Read only
            </span>
          </div>
          {needsHttps && (
            <p
              role="status"
              className="controller-notice controller-notice--warning"
            >
              Open this workspace on the controller’s HTTPS origin with your
              assigned client certificate. Authentication is unavailable on this
              local HTTP preview.
            </p>
          )}
          <p className="controller-copy">
            Use the client certificate assigned to your identity in this browser
            and a matching short-lived access token from your configured issuer.
          </p>
          <label>
            Access token
            <input
              type="password"
              disabled={needsHttps}
              ref={tokenField}
              autoComplete="off"
              spellCheck={false}
              value={tokenInput}
              maxLength={16384}
              onChange={(e) => setTokenInput(e.target.value)}
            />
          </label>
          <p className="controller-token-note">
            The token stays in memory for this tab and is cleared when you
            disconnect or reload.
          </p>
          <button disabled={needsHttps || busy || !tokenInput.trim()}>
            {busy ? "Verifying access…" : "Connect"}
          </button>
        </form>
      ) : (
        <>
          <div className="controller-controls">
            <span className="controller-identity">
              Signed in as <strong>{session.actor}</strong>
            </span>
            <button
              onClick={() => {
                clear();
                setError("");
              }}
            >
              Disconnect
            </button>
          </div>
          <label className="controller-scope">
            <span>Inspection scope</span>
            <Select
              aria-label="Inspection scope"
              ref={scopeInput}
              value={scope}
              onChange={(e) => void load(e.target.value)}
            >
              <option value="">Choose a project</option>
              {selectedProject &&
                !projects.rows.some((p) => p.id === selectedProject.id) && (
                  <option value={`project:${selectedProject.id}`}>
                    {selectedProject.name} (selected from another page)
                  </option>
                )}
              {projects.rows.map((p) => (
                <option key={p.id} value={`project:${p.id}`}>
                  {p.name}
                </option>
              ))}
              {session.platform_admin && (
                <option value="platform">
                  Platform inventory — administrator
                </option>
              )}
            </Select>
          </label>
          <Pages
            name="Projects"
            focus={focusPage === "projects"}
            page={projects}
            busy={busy}
            onPage={(after) => void paginate("projects", after)}
          />
          {!projects.rows.length && <p>No projects on this page.</p>}
          {busy && <p role="status">Reading requested page…</p>}
          {scope && (
            <button
              ref={refreshView}
              disabled={busy}
              onClick={() => void load(scope, true)}
            >
              {busy ? "Reading…" : "Refresh view"}
            </button>
          )}
          {view && (
          <section className="controller-ledger" aria-label="Controller observations">
              <div className="controller-ledger-heading">
                <h2>Evidence ledger</h2>
                <span className="controller-state controller-state--neutral">
                  Scoped view
                </span>
              </div>
              <p className="controller-ledger-note">
                Each list retains at most 100 records. Pages are independent
                observations, not a consistent historical snapshot.
              </p>
              {!session.inspection_version && (
                <p className="controller-notice controller-notice--neutral">
                  Inspection is not advertised by this controller. This
                  workspace shows metadata only.
                </p>
              )}
              {scope === "platform" ? (
                <>
                  <h3>Platform inventory</h3>
                  <p className="controller-section-note">
                    Heartbeat-derived state.
                    {session.inspection_version === 1
                      ? " Select a node to inspect its accepted host, process and plugin observations."
                      : " Host utilization and process measurements are not collected by this endpoint."}
                  </p>
                  <div
                    className="table-wrap"
                    role="region"
                    aria-label="Inventory table"
                    tabIndex={0}
                  >
                    <table>
                      <thead>
                        <tr>
                          <th>Node</th>
                          <th>State</th>
                          <th>Agent</th>
                          <th>Last heartbeat</th>
                        </tr>
                      </thead>
                      <tbody>
                        {view.nodes.rows.map((n) => (
                          <tr key={n.id}>
                            <td>
                              {session.inspection_version === 1 ? (
                                <button
                                  disabled={busy}
                                  onClick={(event) => {
                                    inspectionTrigger.current =
                                      event.currentTarget;
                                    setInspection({
                                      kind: "platform_asset",
                                      node_id: n.id,
                                    });
                                  }}
                                >
                                  {n.id}
                                </button>
                              ) : (
                                n.id
                              )}
                            </td>
                            <td>{n.state}</td>
                            <td>{n.agent_version ?? "Unavailable"}</td>
                            <td>
                              {n.observed_at_ms === null
                                ? "Unavailable"
                                : new Date(n.observed_at_ms).toISOString()}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <Pages
                    name="Inventory"
                    focus={focusPage === "platform_inventory"}
                    page={view.nodes}
                    busy={busy}
                    onPage={(after) =>
                      void paginate("platform_inventory", after)
                    }
                  />
                </>
              ) : (
                <>
                  <h3>Project services</h3>
                  <p className="controller-section-note">
                    Controller status has no retained observation timestamp in
                    this view; freshness is unavailable.
                  </p>
                  <div
                    className="table-wrap"
                    role="region"
                    aria-label="Services table"
                    tabIndex={0}
                  >
                    <table>
                      <thead>
                        <tr>
                          <th>Service</th>
                          <th>Generation observed / desired</th>
                          <th>Ready / assigned / desired</th>
                        </tr>
                      </thead>
                      <tbody>
                        {view.services.rows.map((s) => (
                          <tr key={s.id}>
                            <td>{s.name}</td>
                            <td>
                              {s.observed_generation} / {s.desired_generation}
                            </td>
                            <td>
                              {s.ready_replicas} / {s.assigned_replicas} /{" "}
                              {s.desired_replicas}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <Pages
                    name="Services"
                    focus={focusPage === "services"}
                    page={view.services}
                    busy={busy}
                    onPage={(after) => void paginate("services", after)}
                  />
                  <h3>Project placements</h3>
                  <p className="controller-section-note">
                    Assignments describe desired placement, not proof of a
                    running process.
                    {session.inspection_version === 1
                      ? " Select a placement to inspect its accepted execution evidence."
                      : " Host metrics, processes, plugins and events are unavailable here."}
                  </p>
                  <div
                    className="table-wrap"
                    role="region"
                    aria-label="Placements table"
                    tabIndex={0}
                  >
                    <table>
                      <thead>
                        <tr>
                          <th>Placement</th>
                          <th>Service</th>
                          <th>Revision</th>
                          <th>Replica</th>
                          <th>Generation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {view.placements.rows.map((p) => (
                          <tr key={p.id}>
                            <td>
                              {session.inspection_version === 1 ? (
                                <button
                                  disabled={busy}
                                  onClick={(event) => {
                                    inspectionTrigger.current =
                                      event.currentTarget;
                                    setInspection({
                                      kind: "project_placement",
                                      project_id: scope.slice(8),
                                      placement_id: p.id,
                                    });
                                  }}
                                >
                                  {p.id}
                                </button>
                              ) : (
                                p.id
                              )}
                            </td>
                            <td>{p.service_id}</td>
                            <td>{p.revision_id}</td>
                            <td>{p.replica_ordinal}</td>
                            <td>{p.generation}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <Pages
                    name="Placements"
                    focus={focusPage === "placements"}
                    page={view.placements}
                    busy={busy}
                    onPage={(after) => void paginate("placements", after)}
                  />
                </>
              )}
            </section>
          )}
          {inspection && session.inspection_version === 1 && (
            <Suspense fallback={<p role="status">Opening inspection…</p>}>
              <ControllerInspection
                key={JSON.stringify(inspection)}
                target={inspection}
                adapter={adapter}
                token={token.current}
                onClose={() => {
                  setInspection(null);
                  inspectionTrigger.current?.focus();
                }}
                onDenied={(error) => {
                  clear();
                  setError(error.message);
                }}
              />
            </Suspense>
          )}
        </>
      )}
    </main>
  );
}
