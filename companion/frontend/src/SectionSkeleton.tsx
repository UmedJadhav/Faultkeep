import "./india.css";
export function SectionSkeleton({ section }: { section: string }) {
  return (
    <section
      className={`section-skeleton ${section === "Fleet overview" ? "overview-skeleton" : ""}`}
      aria-label="Loading fleet"
      aria-busy="true"
    >
      <p className="skeleton-status" role="status">
        Loading {section} observations…
      </p>
      <div aria-hidden="true">
        <div className="skeleton-ledgers">
          <div className="skeleton-ledger">
            <span className="skeleton-bar heading" />
            {Array.from({ length: 4 }, (_, i) => (
              <div className="skeleton-ledger-row" key={i}>
                <span className="skeleton-bar" />
                <span className="skeleton-bar wide" />
              </div>
            ))}
          </div>
          <div className="skeleton-ledger provenance">
            <span className="skeleton-bar heading" />
            {Array.from({ length: 4 }, (_, i) => (
              <div className="skeleton-ledger-row" key={i}>
                <span className="skeleton-bar" />
                <span className="skeleton-bar wide" />
              </div>
            ))}
          </div>
        </div>
        <div className="skeleton-section">
          {Array.from({ length: 6 }, (_, i) => (
            <div className="skeleton-row" key={i}>
              <span className="skeleton-bar" />
              <span className="skeleton-bar" />
              <span className="skeleton-bar" />
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
