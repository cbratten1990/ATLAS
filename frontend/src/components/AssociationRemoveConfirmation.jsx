import { useState } from "react";

/* ========================================
   ASSOCIATION REMOVAL CONFIRMATION
   ======================================== */

/**
 * Display a confirmation interface for vulnerability association removal.
 *
 * Allow users to confirm or cancel the removal of a vulnerability
 * association while preserving the underlying asset and vulnerability
 * inventory records.
 *
 * @param {Object} props - Component properties.
 * @param {string} props.hostname - Associated asset hostname.
 * @param {string} props.cveId - Associated vulnerability identifier.
 * @param {(cveId: string) => Promise<void>} props.onConfirm - Association removal callback.
 * @param {() => void} props.onCancel - Association cancellation callback.
 * @returns {import("react").ReactElement}
 */
function AssociationRemoveConfirmation({
  hostname,
  cveId,
  onConfirm,
  onCancel,
}) {
  // Track whether an association removal request is in progress.
  const [isRemoving, setIsRemoving] = useState(false);

  // Store feedback from unsuccessful association removal requests.
  const [errorMessage, setErrorMessage] = useState("");

  /* ========================================
     ASSOCIATION REMOVAL HANDLER
     ======================================== */

  /**
   * Confirm removal of the selected vulnerability association.
   *
   * Execute the supplied removal callback, prevent overlapping
   * submissions, and display feedback when removal fails.
   *
   * @returns {Promise<void>}
   */
  async function handleConfirm() {
    // Prevent overlapping association removal requests.
    if (isRemoving) {
      return;
    }

    // Initialize the association removal state.
    setErrorMessage("");
    setIsRemoving(true);

    try {
      // Execute the association removal callback.
      await onConfirm(cveId);
    } catch (error) {
      // Display feedback from unsuccessful removal requests.
      setErrorMessage(
        error instanceof Error
          ? error.message
          : "An unexpected association removal error occurred.",
      );
    } finally {
      // Restore the association removal interface state.
      setIsRemoving(false);
    }
  }

  /* ========================================
     COMPONENT RENDERING
     ======================================== */

  return (
    <div className="association-remove-confirmation">
      {/* Display the association removal confirmation heading. */}
      <p className="association-remove-heading">Remove association?</p>

      {/* Explain the consequences of removing the association. */}
      <p className="association-remove-description">
        Remove {cveId} from {hostname}? The asset and vulnerability records will
        remain in the inventory.
      </p>

      {/* Display the association removal confirmation controls. */}
      <div className="association-remove-actions">
        <button
          type="button"
          className="association-remove-confirm"
          onClick={handleConfirm}
          disabled={isRemoving}
          aria-label={`Confirm removal of ${cveId} from ${hostname}`}
        >
          {isRemoving ? "Removing..." : "Confirm"}
        </button>

        <button
          type="button"
          className="association-remove-cancel"
          onClick={onCancel}
          disabled={isRemoving}
        >
          Cancel
        </button>
      </div>

      {/* Display feedback from unsuccessful removal requests. */}
      {errorMessage && (
        <p className="association-remove-error" role="alert">
          {errorMessage}
        </p>
      )}
    </div>
  );
}

export default AssociationRemoveConfirmation;
