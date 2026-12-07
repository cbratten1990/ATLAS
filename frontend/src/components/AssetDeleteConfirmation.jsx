import { useState } from "react";

/* ========================================
   ASSET DELETION CONFIRMATION COMPONENT
   ======================================== */

/**
 * Display an inline confirmation interface for asset deletion.
 *
 * Require explicit user confirmation before deleting an asset,
 * prevent overlapping deletion requests, and display appropriate
 * feedback when a deletion operation fails.
 *
 * @param {Object} props - Component properties.
 * @param {string} props.hostname - Hostname of the asset being deleted.
 * @param {(hostname: string) => Promise<void>} props.onConfirm - Asset deletion callback.
 * @param {() => void} props.onCancel - Deletion cancellation callback.
 * @returns {import("react").ReactElement}
 */
function AssetDeleteConfirmation({ hostname, onConfirm, onCancel }) {
  // Track whether an asset deletion request is in progress.
  const [isDeleting, setIsDeleting] = useState(false);

  // Store feedback from unsuccessful deletion requests.
  const [errorMessage, setErrorMessage] = useState("");

  /* ========================================
     ASSET DELETION HANDLER
     ======================================== */

  /**
   * Submit the confirmed asset deletion request.
   *
   * Prevent overlapping deletion operations, invoke the parent
   * deletion callback, and display feedback if the operation fails.
   *
   * @returns {Promise<void>}
   */
  async function handleConfirm() {
    // Prevent duplicate deletion requests.
    if (isDeleting) {
      return;
    }

    // Clear previous errors and activate the loading state.
    setErrorMessage("");
    setIsDeleting(true);

    try {
      // Submit the confirmed asset deletion.
      await onConfirm(hostname);
    } catch (error) {
      // Display feedback from an unsuccessful deletion operation.
      setErrorMessage(
        error instanceof Error
          ? error.message
          : "An unexpected asset deletion error occurred.",
      );
    } finally {
      // Restore the deletion interface state.
      setIsDeleting(false);
    }
  }

  /* ========================================
     COMPONENT RENDERING
     ======================================== */

  return (
    <div className="asset-delete-confirmation">
      {/* Display the destructive-action warning. */}
      <p className="asset-delete-warning">
        Delete <strong>{hostname}</strong>?
      </p>

      {/* Explain the consequences of asset deletion. */}
      <p className="asset-delete-description">
        This permanently removes the asset and its vulnerability associations.
        This action cannot be undone.
      </p>

      {/* Display deletion confirmation controls. */}
      <div className="asset-delete-actions">
        <button
          type="button"
          className="asset-delete-confirm"
          onClick={handleConfirm}
          disabled={isDeleting}
          aria-label={`Confirm deletion of ${hostname}`}
        >
          {isDeleting ? "Deleting..." : "Confirm"}
        </button>

        <button
          type="button"
          className="asset-delete-cancel"
          onClick={onCancel}
          disabled={isDeleting}
        >
          Cancel
        </button>
      </div>

      {/* Display feedback from unsuccessful deletion requests. */}
      {errorMessage && (
        <p className="asset-delete-error" role="alert">
          {errorMessage}
        </p>
      )}
    </div>
  );
}

export default AssetDeleteConfirmation;
