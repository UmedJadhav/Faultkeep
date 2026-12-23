import { Component, Suspense, type ReactNode } from "react";

class PanelErrorBoundary extends Component<
  { children: ReactNode; label: string },
  { failed: boolean }
> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (this.state.failed)
      return (
        <section className="workload-guide" role="alert">
          <h3>{this.props.label} could not load</h3>
          <p>
            The rest of the workspace is still available. Reload the page to
            retry; unsaved selections will reset. No workload operation will be
            retried.
          </p>
          <button onClick={() => window.location.reload()}>Reload page</button>
        </section>
      );
    return this.props.children;
  }
}

export function DeferredPanel({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <PanelErrorBoundary label={label}>
      <Suspense
        fallback={
          <section
            className="workload-guide deferred-panel-loading"
            aria-label={`Loading ${label}`}
            aria-busy="true"
          >
            <p role="status">Loading {label}…</p>
            <div aria-hidden="true">
              <span className="skeleton-bar large" />
              <span className="skeleton-bar" />
              <div className="skeleton-card">
                <span className="skeleton-bar" />
                <span className="skeleton-bar large" />
              </div>
            </div>
          </section>
        }
      >
        {children}
      </Suspense>
    </PanelErrorBoundary>
  );
}
