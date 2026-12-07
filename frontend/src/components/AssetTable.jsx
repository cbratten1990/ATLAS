import { useState } from "react";
import AssetCriticalityEditor from "./AssetCriticalityEditor.jsx";
import AssetDeleteConfirmation from "./AssetDeleteConfirmation.jsx";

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

/**
 * Represent the supported asset criticality filters.
 *
 * @typedef {"ALL"|AssetCriticality} CriticalityFilter
 */

/**
 * Represent the supported hostname sorting directions.
 *
 * @typedef {"ASC"|"DESC"} SortDirection
 */

/* ========================================
   ASSET TABLE COMPONENT
   ======================================== */

/**
 * Display the ATLAS asset inventory in a reusable table.
 *
 * Support hostname searching, criticality filtering, hostname
 * sorting, and optional asset management operations, including
 * criticality modification and permanent asset deletion.
 *
 * @param {Object} props - Component properties.
 * @param {Asset[]} props.assets - Registered asset inventory.
 * @param {boolean} [props.enableManagement=false] - Enable asset management controls.
 * @param {(hostname: string, criticality: AssetCriticality) => Promise<void>} [props.onCriticalityUpdate] - Criticality update callback.
 * @param {(hostname: string) => Promise<void>} [props.onAssetDeleted] - Asset deletion callback.
 * @returns {import("react").ReactElement}
 */
function AssetTable({
  assets,
  enableManagement = false,
  onCriticalityUpdate,
  onAssetDeleted,
}) {
  // Store the current hostname search term.
  const [searchTerm, setSearchTerm] = useState("");

  // Store the selected asset criticality filter.
  const [criticalityFilter, setCriticalityFilter] = useState(
    /** @type {CriticalityFilter} */ ("ALL"),
  );

  // Store the selected hostname sorting direction.
  const [sortDirection, setSortDirection] = useState(
    /** @type {SortDirection} */ ("ASC"),
  );

  // Track the asset currently undergoing criticality editing.
  const [editingHostname, setEditingHostname] = useState(
    /** @type {string|null} */ (null),
  );

  // Track the asset awaiting deletion confirmation.
  const [deletingHostname, setDeletingHostname] = useState(
    /** @type {string|null} */ (null),
  );

  /* ========================================
     MANAGEMENT CONFIGURATION
     ======================================== */

  // Determine whether criticality editing is available.
  /** @type {boolean} */
  const canEdit = enableManagement && typeof onCriticalityUpdate === "function";

  // Determine whether asset deletion is available.
  /** @type {boolean} */
  const canDelete = enableManagement && typeof onAssetDeleted === "function";

  // Determine whether an asset management operation is active.
  /** @type {boolean} */
  const isManagementActive =
    editingHostname !== null || deletingHostname !== null;

  // Determine the number of visible table columns.
  /** @type {number} */
  const columnCount = enableManagement ? 4 : 3;

  /* ========================================
     ASSET FILTERING AND SORTING
     ======================================== */

  // Filter assets using the hostname and criticality criteria.
  /** @type {Asset[]} */
  const filteredAssets = assets.filter((asset) => {
    // Determine whether the hostname matches the search term.
    /** @type {boolean} */
    const matchesHostname = asset.hostname
      .toLowerCase()
      .includes(searchTerm.toLowerCase());

    // Determine whether the criticality matches the selected filter.
    /** @type {boolean} */
    const matchesCriticality =
      criticalityFilter === "ALL" ||
      asset.criticality.toUpperCase() === criticalityFilter;

    return matchesHostname && matchesCriticality;
  });

  // Sort a copy of the filtered inventory by hostname.
  /** @type {Asset[]} */
  const sortedAssets = [...filteredAssets].sort((first, second) =>
    sortDirection === "ASC"
      ? first.hostname.localeCompare(second.hostname)
      : second.hostname.localeCompare(first.hostname),
  );

  /* ========================================
     ASSET CRITICALITY MANAGEMENT
     ======================================== */

  /**
   * Begin editing the criticality of a registered asset.
   *
   * Prevent editing when management functionality is unavailable
   * or another asset management operation is already active.
   *
   * @param {string} hostname - Hostname of the selected asset.
   * @returns {void}
   */
  function handleEdit(hostname) {
    // Prevent overlapping asset management operations.
    if (!canEdit || isManagementActive) {
      return;
    }

    // Activate the criticality editor.
    setEditingHostname(hostname);
  }

  /**
   * Cancel the active asset criticality editing operation.
   *
   * @returns {void}
   */
  function handleCancelEdit() {
    // Close the active criticality editor.
    setEditingHostname(null);
  }

  /**
   * Submit an asset criticality update through the parent component.
   *
   * Close the editor only after the update callback completes
   * successfully. Allow errors to propagate to the editor.
   *
   * @param {string} hostname - Hostname of the asset being updated.
   * @param {AssetCriticality} criticality - Updated criticality classification.
   * @returns {Promise<void>}
   */
  async function handleSaveCriticality(hostname, criticality) {
    // Verify that criticality editing is available.
    if (!canEdit || !onCriticalityUpdate) {
      throw new Error("Asset criticality editing is unavailable.");
    }

    // Submit the requested criticality update.
    await onCriticalityUpdate(hostname, criticality);

    // Close the editor after a successful update.
    setEditingHostname(null);
  }

  /* ========================================
     ASSET DELETION MANAGEMENT
     ======================================== */

  /**
   * Begin the deletion confirmation process for a registered asset.
   *
   * Prevent deletion when management functionality is unavailable
   * or another asset management operation is already active.
   *
   * @param {string} hostname - Hostname of the selected asset.
   * @returns {void}
   */
  function handleDelete(hostname) {
    // Prevent overlapping asset management operations.
    if (!canDelete || isManagementActive) {
      return;
    }

    // Activate the asset deletion confirmation interface.
    setDeletingHostname(hostname);
  }

  /**
   * Cancel the active asset deletion operation.
   *
   * @returns {void}
   */
  function handleCancelDelete() {
    // Close the active deletion confirmation interface.
    setDeletingHostname(null);
  }

  /**
   * Submit a confirmed asset deletion through the parent component.
   *
   * Close the confirmation interface only after the deletion
   * callback completes successfully. Allow errors to propagate
   * to the confirmation component for appropriate feedback.
   *
   * @param {string} hostname - Hostname of the asset being deleted.
   * @returns {Promise<void>}
   */
  async function handleConfirmDelete(hostname) {
    // Verify that asset deletion is available.
    if (!canDelete || !onAssetDeleted) {
      throw new Error("Asset deletion is unavailable.");
    }

    // Submit the confirmed asset deletion.
    await onAssetDeleted(hostname);

    // Clear the active deletion operation.
    setDeletingHostname(null);
  }

  /* ========================================
     COMPONENT RENDERING
     ======================================== */

  return (
    <section className="asset-table">
      <h2>Asset Inventory</h2>

      {/* Display the hostname search input. */}
      <input
        type="text"
        aria-label="Search assets by hostname"
        placeholder="Search assets by hostname..."
        value={searchTerm}
        onChange={(event) => setSearchTerm(event.target.value)}
        disabled={isManagementActive}
      />

      {/* Display the asset criticality filter. */}
      <select
        className="criticality-filter"
        aria-label="Filter assets by criticality"
        value={criticalityFilter}
        onChange={(event) =>
          setCriticalityFilter(
            /** @type {CriticalityFilter} */ (event.target.value),
          )
        }
        disabled={isManagementActive}
      >
        <option value="ALL">All Criticalities</option>
        <option value="CRITICAL">Critical</option>
        <option value="HIGH">High</option>
        <option value="MEDIUM">Medium</option>
        <option value="LOW">Low</option>
      </select>

      {/* Display the hostname sorting control. */}
      <select
        className="sort-direction"
        aria-label="Sort assets by hostname"
        value={sortDirection}
        onChange={(event) =>
          setSortDirection(/** @type {SortDirection} */ (event.target.value))
        }
        disabled={isManagementActive}
      >
        <option value="ASC">Hostname A–Z</option>
        <option value="DESC">Hostname Z–A</option>
      </select>

      {/* Display the filtered and total asset counts. */}
      <p className="asset-count">
        Showing {filteredAssets.length} of {assets.length} assets
      </p>

      {/* Display the registered asset inventory. */}
      <table>
        <thead>
          <tr>
            <th scope="col">Hostname</th>
            <th scope="col">IP Address</th>
            <th scope="col">Criticality</th>

            {enableManagement && <th scope="col">Actions</th>}
          </tr>
        </thead>

        <tbody>
          {sortedAssets.length === 0 ? (
            // Display an empty state when no assets are available.
            <tr>
              <td colSpan={columnCount}>No assets found.</td>
            </tr>
          ) : (
            sortedAssets.map((asset) => {
              // Determine whether this asset is being edited.
              /** @type {boolean} */
              const isEditing =
                enableManagement && editingHostname === asset.hostname;

              // Determine whether this asset is awaiting deletion.
              /** @type {boolean} */
              const isDeleting =
                enableManagement && deletingHostname === asset.hostname;

              // Normalize criticality for consistent presentation.
              /** @type {string} */
              const criticality = asset.criticality.toUpperCase();

              return (
                <tr key={asset.hostname}>
                  <td>{asset.hostname}</td>
                  <td>{asset.ip_address}</td>

                  {/* Display the asset criticality badge. */}
                  <td>
                    <span
                      className={`criticality-badge ${criticality.toLowerCase()}`}
                    >
                      {criticality}
                    </span>
                  </td>

                  {/* Display optional asset management controls. */}
                  {enableManagement && (
                    <td className="asset-management-cell">
                      {isEditing ? (
                        <AssetCriticalityEditor
                          asset={asset}
                          onSave={handleSaveCriticality}
                          onCancel={handleCancelEdit}
                        />
                      ) : isDeleting ? (
                        <AssetDeleteConfirmation
                          hostname={asset.hostname}
                          onConfirm={handleConfirmDelete}
                          onCancel={handleCancelDelete}
                        />
                      ) : (
                        <div className="asset-management-actions">
                          <button
                            type="button"
                            className="asset-edit-button"
                            aria-label={`Edit criticality for ${asset.hostname}`}
                            onClick={() => handleEdit(asset.hostname)}
                            disabled={!canEdit || isManagementActive}
                          >
                            Edit
                          </button>

                          <button
                            type="button"
                            className="asset-delete-button"
                            aria-label={`Delete ${asset.hostname}`}
                            onClick={() => handleDelete(asset.hostname)}
                            disabled={!canDelete || isManagementActive}
                          >
                            Delete
                          </button>
                        </div>
                      )}
                    </td>
                  )}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </section>
  );
}

export default AssetTable;
