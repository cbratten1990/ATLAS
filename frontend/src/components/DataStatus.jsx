/**
 * Reusable data retrieval status component for the ATLAS frontend.
 *
 * Communicates loading states and unsuccessful data retrieval
 * operations without presenting unavailable data as an empty inventory.
 */

// =============================================================================
// DATA STATUS COMPONENT
// =============================================================================

/**
 * Display feedback for an asynchronous data retrieval operation.
 *
 * @param {Object} props - Component properties.
 * @param {boolean} props.isLoading - Whether data retrieval is in progress.
 * @param {string} props.errorMessage - Data retrieval failure message.
 * @param {string} [props.loadingMessage] - Customized loading message.
 * @returns {import("react").ReactElement | null} Data retrieval status interface.
 */
function DataStatus({
  isLoading,
  errorMessage,
  loadingMessage = "Loading data...",
}) {
  // Display feedback while data retrieval is in progress.
  if (isLoading) {
    return (
      <div className="data-status data-status-loading" role="status">
        <span className="data-status-spinner" aria-hidden="true" />

        <span>{loadingMessage}</span>
      </div>
    );
  }

  // Display feedback when data retrieval fails.
  if (errorMessage) {
    return (
      <div className="data-status data-status-error" role="alert">
        <span className="data-status-error-heading">Data unavailable</span>

        <span className="data-status-error-message">{errorMessage}</span>
      </div>
    );
  }

  // Successful data retrieval requires no additional status feedback.
  return null;
}

export default DataStatus;
