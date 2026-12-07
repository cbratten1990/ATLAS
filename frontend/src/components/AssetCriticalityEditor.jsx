import { useState } from "react";

/* ========================================
   TYPE DEFINITIONS
   ======================================== */

/**
 * Represent the supported asset criticality classifications.
 *
 * @typedef {"LOW"|"MEDIUM"|"HIGH"|"CRITICAL"} AssetCriticality
 */

/**
 * Represent a registered asset within the ATLAS inventory.
 *
 * @typedef {Object} Asset
 * @property {string} hostname - Registered asset hostname.
 * @property {string} ip_address - Registered asset IP address.
 * @property {string} criticality - Current asset criticality.
 */

/* ========================================
   ASSET CRITICALITY EDITOR
   ======================================== */

/**
 * Display an inline editor for modifying asset criticality.
 *
 * Allow users to select a new criticality classification,
 * save their changes, or cancel the editing operation.
 *
 * @param {Object} props - Component properties.
 * @param {Asset} props.asset - Asset being edited.
 * @param {(hostname: string, criticality: AssetCriticality) => Promise<void>} props.onSave - Criticality update callback.
 * @param {() => void} props.onCancel - Editing cancellation callback.
 * @returns {import("react").ReactElement}
 */
function AssetCriticalityEditor({ asset, onSave, onCancel }) {
  // Normalize the current asset criticality classification.
  /** @type {AssetCriticality} */
  const originalCriticality = /** @type {AssetCriticality} */ (
    asset.criticality.toUpperCase()
  );

  // Store the selected asset criticality classification.
  const [criticality, setCriticality] = useState(originalCriticality);

  // Track whether a criticality update is currently in progress.
  const [isSaving, setIsSaving] = useState(false);

  // Store feedback from unsuccessful criticality updates.
  const [errorMessage, setErrorMessage] = useState("");

  /**
   * Submit the selected asset criticality classification.
   *
   * Prevent unnecessary or overlapping updates and display
   * feedback when the update operation fails.
   *
   * @returns {Promise<void>}
   */
  async function handleSave() {
    // Prevent overlapping requests and unchanged submissions.
    if (isSaving || criticality === originalCriticality) {
      return;
    }

    // Clear feedback from previous update attempts.
    setErrorMessage("");

    // Disable editing controls while the update is in progress.
    setIsSaving(true);

    try {
      // Submit the selected criticality through the parent callback.
      await onSave(asset.hostname, criticality);
    } catch (error) {
      // Display feedback when the criticality update fails.
      setErrorMessage(
        error instanceof Error
          ? error.message
          : "An unexpected asset criticality update error occurred.",
      );
    } finally {
      // Restore editing controls after the operation finishes.
      setIsSaving(false);
    }
  }

  // Render the inline asset criticality editor.
  return (
    <div className="asset-criticality-editor">
      {/* Display the available asset criticality classifications. */}
      <select
        className="asset-criticality-select"
        aria-label={`Criticality for ${asset.hostname}`}
        value={criticality}
        onChange={(event) =>
          setCriticality(/** @type {AssetCriticality} */ (event.target.value))
        }
        disabled={isSaving}
      >
        <option value="LOW">Low</option>
        <option value="MEDIUM">Medium</option>
        <option value="HIGH">High</option>
        <option value="CRITICAL">Critical</option>
      </select>

      {/* Display the available editing actions. */}
      <div className="asset-criticality-actions">
        {/* Submit the selected criticality classification. */}
        <button
          type="button"
          className="asset-edit-save"
          onClick={handleSave}
          disabled={isSaving || criticality === originalCriticality}
        >
          {isSaving ? "Saving..." : "Save"}
        </button>

        {/* Cancel the current editing operation. */}
        <button
          type="button"
          className="asset-edit-cancel"
          onClick={onCancel}
          disabled={isSaving}
        >
          Cancel
        </button>
      </div>

      {/* Display feedback from unsuccessful update attempts. */}
      {errorMessage && (
        <p className="asset-edit-error" role="alert">
          {errorMessage}
        </p>
      )}
    </div>
  );
}

export default AssetCriticalityEditor;
