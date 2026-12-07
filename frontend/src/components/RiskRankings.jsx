/* ========================================
   TYPE DEFINITIONS
   ======================================== */

/**
 * Represent an individual cybersecurity risk assessment.
 *
 * @typedef {Object} RiskAssessment
 * @property {string} hostname - Hostname of the assessed asset.
 * @property {string} cve_id - Identifier of the associated vulnerability.
 * @property {number} risk_score - Calculated cybersecurity risk score.
 * @property {"critical"|"high"|"medium"|"low"} risk_level - Calculated risk classification.
 */

/**
 * Represent aggregated risk statistics for an individual asset.
 *
 * @typedef {Object} AssetRiskSummary
 * @property {number} total_assessments - Total associated risk assessments.
 * @property {number} critical - Number of critical risk assessments.
 * @property {number} high - Number of high risk assessments.
 * @property {number} medium - Number of medium risk assessments.
 * @property {number} low - Number of low risk assessments.
 */

/**
 * Represent a cybersecurity risk report for an individual asset.
 *
 * @typedef {Object} AssetRiskReport
 * @property {string} hostname - Hostname of the registered asset.
 * @property {AssetRiskSummary} summary - Aggregated asset risk statistics.
 * @property {RiskAssessment[]} assessments - Prioritized risk assessments.
 */

/* ========================================
   RISK REPORTING CONSTANTS
   ======================================== */

// Define the maximum risk score supported by the ATLAS risk engine.
/** @type {number} */
const MAX_RISK_SCORE = 16;

/* ========================================
   RISK RANKINGS COMPONENT
   ======================================== */

/**
 * Display registered assets ranked by their highest individual
 * cybersecurity risk score.
 *
 * Preserve the prioritized ordering supplied by the ATLAS backend
 * and distinguish assessed assets from unassessed assets.
 *
 * @param {Object} props - Component properties.
 * @param {AssetRiskReport[]} props.rankings - Prioritized asset risk reports.
 * @returns {import("react").ReactElement}
 */
function RiskRankings({ rankings }) {
  // Display an empty state when no asset risk reports are available.
  if (rankings.length === 0) {
    return (
      <section className="risk-rankings">
        <h2>Asset Risk Rankings</h2>
        <p>Assets prioritized by their highest individual risk score.</p>

        <p className="risk-rankings-empty">
          No asset risk reports are currently available.
        </p>
      </section>
    );
  }

  // Render the asset risk rankings section.
  return (
    <section className="risk-rankings">
      <h2>Asset Risk Rankings</h2>
      <p>Assets prioritized by their highest individual risk score.</p>
      <p>Total ranked assets: {rankings.length}</p>

      {/* Display prioritized cybersecurity risk reports in a structured table. */}
      <table className="risk-rankings-table">
        <thead>
          <tr>
            <th scope="col">Rank</th>
            <th scope="col">Hostname</th>
            <th scope="col">Risk Assessments</th>
            <th scope="col">Highest Risk Score</th>
            <th scope="col">Risk Level</th>
          </tr>
        </thead>

        <tbody>
          {/* Generate a table row for each prioritized asset report. */}
          {rankings.map((report, index) => {
            // Determine whether the asset has associated risk assessments.
            /** @type {boolean} */
            const hasAssessments = report.assessments.length > 0;

            // Retrieve the highest prioritized risk assessment.
            /** @type {RiskAssessment|null} */
            const highestAssessment = hasAssessments
              ? report.assessments[0]
              : null;

            // Determine the risk score displayed for the asset.
            /** @type {string} */
            const riskScore = highestAssessment
              ? `${highestAssessment.risk_score} / ${MAX_RISK_SCORE}`
              : "—";

            // Determine the risk classification displayed for the asset.
            /** @type {string} */
            const riskLevel = highestAssessment
              ? highestAssessment.risk_level
              : "Unassessed";

            // Generate the CSS classes for the asset's risk badge.
            /** @type {string} */
            const riskBadgeClass = `risk-badge risk-${riskLevel.toLowerCase()}`;

            // Render the individual asset risk report.
            return (
              <tr key={report.hostname}>
                {/* Display the asset's ranking position. */}
                <td>{index + 1}</td>

                {/* Display the asset's hostname. */}
                <td>{report.hostname}</td>

                {/* Display the total number of risk assessments. */}
                <td>{report.summary.total_assessments}</td>

                {/* Display the highest individual risk score. */}
                <td>{riskScore}</td>

                {/* Display the corresponding risk classification badge. */}
                <td>
                  <span className={riskBadgeClass}>{riskLevel}</span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>

      {/* Explain the risk scoring methodology used by ATLAS. */}
      <p className="risk-scoring-note">
        Risk scores range from 1 to {MAX_RISK_SCORE} and are calculated by
        multiplying asset criticality by vulnerability severity. Unassessed
        assets have no associated vulnerability assessments.
      </p>
    </section>
  );
}

export default RiskRankings;
