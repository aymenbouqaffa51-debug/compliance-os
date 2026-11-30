/** Route-level transition state. Skeletons deliberately contain no demo values. */
export default function Loading() {
  return (
    <main className="ks-loading" aria-busy="true" aria-label="Loading workspace">
      <div className="ks-loading-heading">
        <span className="ks-skeleton ks-loading-eyebrow" />
        <span className="ks-skeleton ks-loading-title" />
        <span className="ks-skeleton ks-loading-description" />
      </div>
      <div className="ks-loading-metrics">
        {Array.from({ length: 4 }, (_, index) => (
          <div className="ks-loading-card" key={index}>
            <span className="ks-skeleton ks-loading-label" />
            <span className="ks-skeleton ks-loading-value" />
            <span className="ks-skeleton ks-loading-hint" />
          </div>
        ))}
      </div>
      <div className="ks-loading-content">
        <div className="ks-loading-card ks-loading-main">
          <span className="ks-skeleton ks-loading-title-small" />
          <span className="ks-skeleton ks-loading-row" />
          <span className="ks-skeleton ks-loading-row" />
          <span className="ks-skeleton ks-loading-row" />
        </div>
        <div className="ks-loading-card ks-loading-side">
          <span className="ks-skeleton ks-loading-title-small" />
          <span className="ks-skeleton ks-loading-row" />
          <span className="ks-skeleton ks-loading-row" />
        </div>
      </div>
      <span className="sr-only" role="status">Loading workspace</span>
    </main>
  );
}
