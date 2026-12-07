import MetricCard from "./MetricCard.jsx";

/**
 * Display aggregated cybersecurity risk statistics for the asset inventory.
 *
 * @param {Object} props - Component properties.
 * @param {Object|null} props.summary - Inventory-wide risk statistics.
 * @param {number} props.summary.total_assets - Total registered assets.
 * @param {number} props.summary.total_assessments - Total risk assessments.
 * @param {number} props.summary.critical - Critical risk count.
 * @param {number} props.summary.high - High risk count.
 * @param {number} props.summary.medium - Medium risk count.
 * @param {number} props.summary.low - Low risk count.
 */
function RiskSummary({ summary }) {
  // Display a fallback message when risk statistics are unavailable.
  if (summary === null) {
    return (
      <section className="risk-summary">
        <h2>Risk Summary</h2>
        <p>Risk statistics are currently unavailable.</p>
      </section>
    );
  }

  return (
    <section className="risk-summary">
      <h2>Risk Summary</h2>

      {/* Display calculated cybersecurity risk metrics. */}
      <div className="metrics-grid">
        <MetricCard title="Total Assets" value={summary.total_assets} />

        <MetricCard
          title="Total Risk Assessments"
          value={summary.total_assessments}
        />

        <MetricCard title="Critical Risks" value={summary.critical} />

        <MetricCard title="High Risks" value={summary.high} />

        <MetricCard title="Medium Risks" value={summary.medium} />

        <MetricCard title="Low Risks" value={summary.low} />
      </div>
    </section>
  );
}

export default RiskSummary;
