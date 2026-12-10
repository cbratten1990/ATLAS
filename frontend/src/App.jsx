import DataStatus from "./components/DataStatus.jsx";
import { buildApiUrl } from "./config/api.js";
import AssetForm from "./components/AssetForm.jsx";
import AssetTable from "./components/AssetTable.jsx";
import AssetVulnerabilityManager from "./components/AssetVulnerabilityManager.jsx";
import MetricCard from "./components/MetricCard.jsx";
import RiskSummary from "./components/RiskSummary.jsx";
import Sidebar from "./components/Sidebar.jsx";
import VulnerabilityTable from "./components/VulnerabilityTable";
import RiskRankings from "./components/RiskRankings.jsx";
import VulnerabilityForm from "./components/VulnerabilityForm.jsx";
import "./App.css";
import { useCallback, useEffect, useRef, useState } from "react";

// Render the main ATLAS application layout.
function App() {
  const [assets, setAssets] = useState([]);

  const [vulnerabilities, setVulnerabilities] = useState([]);

  // Store inventory-wide cybersecurity risk statistics.
  const [riskSummary, setRiskSummary] = useState(null);

  // Store prioritized cybersecurity risk reports for registered assets.
  const [riskRankings, setRiskRankings] = useState([]);

  // Track independent data retrieval states.
  const [isAssetsLoading, setIsAssetsLoading] = useState(true);
  const [assetsError, setAssetsError] = useState("");
  const [isVulnerabilitiesLoading, setIsVulnerabilitiesLoading] =
    useState(true);
  const [vulnerabilitiesError, setVulnerabilitiesError] = useState("");
  const [isRiskLoading, setIsRiskLoading] = useState(true);
  const [riskError, setRiskError] = useState("");

  const assetsReady = !isAssetsLoading && !assetsError;
  const vulnerabilitiesReady =
    !isVulnerabilitiesLoading && !vulnerabilitiesError;
  const riskReady = !isRiskLoading && !riskError;

  // Track the most recent risk reporting synchronization request.
  /** @type {{current: number}} */
  const riskRequestId = useRef(0);

  // Track which application page is currently selected.
  const [activePage, setActivePage] = useState("Dashboard");

  // Calculate the number of critical vulnerabilities.
  /** @type {number} */
  const criticalFindings = vulnerabilities.filter(
    (vulnerability) => vulnerability.severity.toUpperCase() === "CRITICAL",
  ).length;

  // Identify assets with high or critical importance.
  const highCriticalityAssets = assets.filter(
    (asset) =>
      asset.criticality.toUpperCase() === "HIGH" ||
      asset.criticality.toUpperCase() === "CRITICAL",
  );

  // Load the vulnerability inventory and cancel pending work on cleanup.
  useEffect(() => {
    const controller = new AbortController();

    /** @returns {Promise<void>} */
    async function fetchVulnerabilities() {
      try {
        const response = await fetch(buildApiUrl("/vulnerabilities"), {
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error("Failed to retrieve vulnerability inventory.");
        }
        const data = await response.json();
        if (!controller.signal.aborted) {
          setVulnerabilities(data);
          setVulnerabilitiesError("");
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          console.error("Error loading vulnerability inventory:", error);
          setVulnerabilitiesError(
            "Unable to retrieve the vulnerability inventory. Verify that the ATLAS backend is running, then reload the page.",
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setIsVulnerabilitiesLoading(false);
        }
      }
    }

    void fetchVulnerabilities();
    return () => controller.abort();
  }, []);

  // Load the asset inventory and cancel pending work on cleanup.
  useEffect(() => {
    const controller = new AbortController();

    /** @returns {Promise<void>} */
    async function fetchAssets() {
      try {
        const response = await fetch(buildApiUrl("/assets"), {
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error("Failed to retrieve asset inventory.");
        }
        const data = await response.json();
        if (!controller.signal.aborted) {
          setAssets(data);
          setAssetsError("");
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          console.error("Error loading asset inventory:", error);
          setAssetsError(
            "Unable to retrieve the asset inventory. Verify that the ATLAS backend is running, then reload the page.",
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setIsAssetsLoading(false);
        }
      }
    }

    void fetchAssets();
    return () => controller.abort();
  }, []);

  /* ========================================
   RISK REPORT SYNCHRONIZATION
   ======================================== */

  /**
   * Retrieve and synchronize current cybersecurity risk reporting data.
   *
   * Request inventory-wide risk statistics and prioritized asset risk
   * reports concurrently. Prevent outdated requests from overwriting
   * newer application state.
   *
   * @returns {Promise<void>}
   * @throws {Error} If the latest synchronization request fails.
   */
  const refreshRiskReports = useCallback(async () => {
    // Assign a unique identifier to this synchronization request.
    /** @type {number} */
    const requestId = ++riskRequestId.current;
    setIsRiskLoading(true);
    setRiskError("");

    try {
      // Retrieve both risk reporting resources concurrently.
      const [summaryResponse, rankingsResponse] = await Promise.all([
        fetch(buildApiUrl("/risk/summary")),
        fetch(buildApiUrl("/risk/rankings")),
      ]);

      // Verify that both requests completed successfully.
      if (!summaryResponse.ok || !rankingsResponse.ok) {
        throw new Error("Failed to refresh risk reporting data.");
      }

      // Deserialize the returned risk reporting resources.
      const [updatedSummary, updatedRankings] = await Promise.all([
        summaryResponse.json(),
        rankingsResponse.json(),
      ]);

      // Ignore results superseded by a more recent request.
      if (requestId !== riskRequestId.current) {
        return;
      }

      // Synchronize the application risk reporting state.
      setRiskSummary(updatedSummary);
      setRiskRankings(updatedRankings);
    } catch (error) {
      // Ignore failures belonging to superseded requests.
      if (requestId !== riskRequestId.current) {
        return;
      }

      // Prevent outdated risk reporting data from remaining visible.
      setRiskSummary(null);
      setRiskRankings([]);
      setRiskError(
        "Unable to retrieve risk reports. Verify that the ATLAS backend is running, then reload the page.",
      );

      // Record the synchronization failure.
      console.error("Risk reporting synchronization failed:", error);

      // Propagate the failure while preserving its original cause.
      throw new Error("Risk reporting data could not be refreshed.", {
        cause: error,
      });
    } finally {
      if (requestId === riskRequestId.current) {
        setIsRiskLoading(false);
      }
    }
  }, []);

  // Load risk reports on mount and invalidate pending results on cleanup.
  useEffect(() => {
    // Track whether the initial loading effect remains active.
    /** @type {boolean} */
    let isActive = true;

    /**
     * Initialize cybersecurity risk reporting asynchronously.
     *
     * Defer synchronization until after the effect's synchronous
     * execution and prevent initialization following effect cleanup.
     *
     * @returns {Promise<void>}
     */
    async function initializeRiskReports() {
      await Promise.resolve();

      if (!isActive) {
        return;
      }

      try {
        await refreshRiskReports();
      } catch {
        // The shared refresh function already records the failure.
      }
    }

    void initializeRiskReports();

    return () => {
      isActive = false;

      // Invalidate outstanding risk synchronization requests.
      riskRequestId.current += 1;
    };
  }, [refreshRiskReports]);

  /**
   * Synchronize application data following successful asset registration.
   *
   * Update the local asset inventory and retrieve current risk statistics
   * and prioritized asset risk reports from the backend.
   *
   * @param {Object} createdAsset - Newly registered asset.
   * @param {string} createdAsset.hostname - Registered asset hostname.
   * @param {string} createdAsset.ip_address - Registered asset IP address.
   * @param {string} createdAsset.criticality - Asset criticality classification.
   * @returns {Promise<void>}
   */
  async function handleAssetCreated(createdAsset) {
    // Add the successfully registered asset to the local inventory.
    setAssets((previousAssets) => [
      ...previousAssets.filter(
        (asset) => asset.hostname !== createdAsset.hostname,
      ),
      createdAsset,
    ]);

    // Refresh risk reports; the form handles synchronization failures.
    await refreshRiskReports();
  }

  /**
   * Update the criticality classification of a registered asset.
   *
   * Submit the requested criticality update to the ATLAS backend,
   * synchronize the local asset inventory, and retrieve updated
   * cybersecurity risk reporting data.
   *
   * @param {string} hostname - Hostname of the asset being updated.
   * @param {"LOW"|"MEDIUM"|"HIGH"|"CRITICAL"} criticality - Updated criticality classification.
   * @returns {Promise<void>}
   * @throws {Error} If the asset criticality update fails.
   */
  async function handleAssetCriticalityUpdate(hostname, criticality) {
    // Encode the hostname for safe inclusion in the request URL.
    /** @type {string} */
    const encodedHostname = encodeURIComponent(hostname);

    // Construct the asset criticality update endpoint.
    /** @type {string} */
    const endpoint = buildApiUrl(`/assets/${encodedHostname}`);

    // Submit the requested criticality update to the backend.
    /** @type {Response} */
    const response = await fetch(endpoint, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        criticality,
      }),
    });

    // Process unsuccessful asset criticality updates.
    if (!response.ok) {
      /** @type {string} */
      let errorMessage = `Asset criticality update failed (HTTP ${response.status}).`;

      try {
        // Deserialize the backend error response.
        const errorData = await response.json();

        // Extract the backend error message when available.
        if (typeof errorData.detail === "string") {
          errorMessage = errorData.detail;
        } else if (Array.isArray(errorData.detail)) {
          errorMessage = errorData.detail
            .map((error) => {
              const field = error.loc.slice(1).join(".");
              return `${field}: ${error.msg}`;
            })
            .join("; ");
        }
      } catch {
        // Preserve the generic error message when parsing fails.
      }

      // Propagate the failure to the asset criticality editor.
      throw new Error(errorMessage);
    }

    // Deserialize the successfully updated asset.
    /** @type {{hostname: string, ip_address: string, criticality: string}} */
    const updatedAsset = await response.json();

    // Synchronize the updated asset with the local inventory.
    setAssets((previousAssets) =>
      previousAssets.map((asset) =>
        asset.hostname === hostname ? updatedAsset : asset,
      ),
    );

    // Preserve the successful mutation if risk synchronization fails.
    try {
      await refreshRiskReports();
    } catch {
      // The shared refresh function already clears stale data and logs the failure.
    }
  }

  /**
   * Delete a registered asset from the ATLAS inventory.
   *
   * Submit an asset deletion request to the backend, remove the
   * successfully deleted asset from the local inventory, and
   * refresh cybersecurity risk reporting data.
   *
   * @param {string} hostname - Hostname of the asset being deleted.
   * @returns {Promise<void>}
   * @throws {Error} If the asset deletion request fails.
   */
  async function handleAssetDeleted(hostname) {
    // Encode the hostname for safe inclusion in the request URL.
    /** @type {string} */
    const encodedHostname = encodeURIComponent(hostname);

    // Construct the asset deletion endpoint.
    /** @type {string} */
    const endpoint = buildApiUrl(`/assets/${encodedHostname}`);

    // Submit the asset deletion request to the backend.
    /** @type {Response} */
    const response = await fetch(endpoint, {
      method: "DELETE",
    });

    // Process unsuccessful asset deletion requests.
    if (!response.ok) {
      /** @type {string} */
      let errorMessage = `Asset deletion failed (HTTP ${response.status}).`;

      try {
        // Deserialize the backend error response.
        const errorData = await response.json();

        // Extract the backend error message when available.
        if (typeof errorData.detail === "string") {
          errorMessage = errorData.detail;
        }
      } catch {
        // Preserve the generic error message when parsing fails.
      }

      // Propagate the failure to the asset management interface.
      throw new Error(errorMessage);
    }

    // Remove the successfully deleted asset from the local inventory.
    setAssets((previousAssets) =>
      previousAssets.filter((asset) => asset.hostname !== hostname),
    );

    // Preserve the successful mutation if risk synchronization fails.
    try {
      await refreshRiskReports();
    } catch {
      // The shared refresh function already clears stale data and logs the failure.
    }
  }

  /* ========================================
   VULNERABILITY MANAGEMENT HANDLERS
   ======================================== */

  /**
   * Synchronize application data following vulnerability registration.
   *
   * Add the successfully registered vulnerability to the local
   * vulnerability inventory and update dependent application
   * components through React state management.
   *
   * @param {Object} createdVulnerability - Newly registered vulnerability.
   * @param {string} createdVulnerability.cve_id - Vulnerability CVE identifier.
   * @param {string} createdVulnerability.description - Vulnerability description.
   * @param {string} createdVulnerability.severity - Vulnerability severity classification.
   * @returns {Promise<void>}
   */
  async function handleVulnerabilityCreated(createdVulnerability) {
    // Synchronize the newly registered vulnerability with the local inventory.
    setVulnerabilities((previousVulnerabilities) => [
      ...previousVulnerabilities.filter(
        (vulnerability) => vulnerability.cve_id !== createdVulnerability.cve_id,
      ),
      createdVulnerability,
    ]);
  }

  /**
   * Update the severity classification of a registered vulnerability.
   *
   * Submit the requested severity update to the ATLAS backend,
   * synchronize the local vulnerability inventory, and retrieve
   * updated cybersecurity risk reports for affected assets.
   *
   * @param {string} cveId - Identifier of the vulnerability being updated.
   * @param {"LOW"|"MEDIUM"|"HIGH"|"CRITICAL"} severity - Updated severity classification.
   * @returns {Promise<void>}
   * @throws {Error} If the vulnerability severity update fails.
   */
  async function handleVulnerabilitySeverityUpdate(cveId, severity) {
    // Encode the CVE identifier for safe inclusion in the request URL.
    /** @type {string} */
    const encodedCveId = encodeURIComponent(cveId);

    // Construct the vulnerability severity update endpoint.
    /** @type {string} */
    const endpoint = buildApiUrl(`/vulnerabilities/${encodedCveId}`);

    // Submit the requested vulnerability severity update.
    /** @type {Response} */
    const response = await fetch(endpoint, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ severity }),
    });

    // Process unsuccessful vulnerability severity updates.
    if (!response.ok) {
      /** @type {string} */
      let errorMessage = `Vulnerability severity update failed (HTTP ${response.status}).`;

      try {
        // Deserialize the backend error response.
        const errorData = await response.json();

        // Extract the backend error message when available.
        if (typeof errorData.detail === "string") {
          errorMessage = errorData.detail;
        } else if (Array.isArray(errorData.detail)) {
          errorMessage = errorData.detail
            .map((error) => {
              /** @type {string} */
              const field = error.loc.slice(1).join(".");

              return `${field}: ${error.msg}`;
            })
            .join("; ");
        }
      } catch {
        // Preserve the generic error message when parsing fails.
      }

      // Propagate the failure to the vulnerability severity editor.
      throw new Error(errorMessage);
    }

    // Deserialize the successfully updated vulnerability.
    /** @type {{cve_id: string, description: string, severity: string}} */
    const updatedVulnerability = await response.json();

    // Synchronize the updated vulnerability with the local inventory.
    setVulnerabilities((previousVulnerabilities) =>
      previousVulnerabilities.map((vulnerability) =>
        vulnerability.cve_id === cveId ? updatedVulnerability : vulnerability,
      ),
    );

    // Preserve the successful mutation if risk synchronization fails.
    try {
      await refreshRiskReports();
    } catch {
      // The shared refresh function already clears stale data and logs the failure.
    }
  }

  /**
   * Delete a registered vulnerability from the ATLAS inventory.
   *
   * Submit a vulnerability deletion request to the backend,
   * remove the successfully deleted vulnerability from the
   * local inventory, and refresh cybersecurity risk reporting
   * data for affected assets.
   *
   * @param {string} cveId - Identifier of the vulnerability being deleted.
   * @returns {Promise<void>}
   * @throws {Error} If the vulnerability deletion request fails.
   */
  async function handleVulnerabilityDeleted(cveId) {
    // Encode the CVE identifier for safe inclusion in the request URL.
    /** @type {string} */
    const encodedCveId = encodeURIComponent(cveId);

    // Construct the vulnerability deletion endpoint.
    /** @type {string} */
    const endpoint = buildApiUrl(`/vulnerabilities/${encodedCveId}`);

    // Submit the vulnerability deletion request.
    /** @type {Response} */
    const response = await fetch(endpoint, {
      method: "DELETE",
    });

    // Process unsuccessful vulnerability deletion requests.
    if (!response.ok) {
      /** @type {string} */
      let errorMessage = `Vulnerability deletion failed (HTTP ${response.status}).`;

      try {
        // Deserialize the backend error response.
        const errorData = await response.json();

        // Extract the backend error message when available.
        if (typeof errorData.detail === "string") {
          errorMessage = errorData.detail;
        }
      } catch {
        // Preserve the generic error message when parsing fails.
      }

      // Propagate the failure to the deletion confirmation interface.
      throw new Error(errorMessage);
    }

    // Remove the successfully deleted vulnerability from the local inventory.
    setVulnerabilities((previousVulnerabilities) =>
      previousVulnerabilities.filter(
        (vulnerability) => vulnerability.cve_id !== cveId,
      ),
    );

    // Preserve the successful mutation if risk synchronization fails.
    try {
      await refreshRiskReports();
    } catch {
      // The shared refresh function already clears stale data and logs the failure.
    }
  }

  /* ========================================
   ASSOCIATION MANAGEMENT HANDLERS
   ======================================== */

  /**
   * Synchronize cybersecurity risk reports following an association change.
   *
   * Retrieve updated inventory-wide risk statistics and prioritized
   * asset risk reports after a vulnerability association has been
   * successfully created or removed.
   *
   * @returns {Promise<void>}
   * @throws {Error} If risk reporting synchronization fails.
   */
  async function handleAssociationChanged() {
    try {
      await refreshRiskReports();
    } catch (error) {
      throw new Error(
        "Association changed, but risk reporting data could not be refreshed.",
        { cause: error },
      );
    }
  }

  return (
    <div className="app-layout">
      {/* Display the application sidebar and share navigation state. */}
      <Sidebar activePage={activePage} setActivePage={setActivePage} />

      <main>
        {activePage !== "Risk Reports" && riskError && (
          <DataStatus isLoading={false} errorMessage={riskError} />
        )}
        {/* Display dashboard content only when Dashboard is selected. */}
        {activePage === "Dashboard" && (
          <div className="dashboard-content">
            <h1>ATLAS</h1>
            <h2>Cybersecurity Risk Management Platform</h2>
            <p>Security Operations Dashboard</p>

            <div className="metrics-grid">
              <MetricCard
                title="Total Assets"
                value={assetsReady ? assets.length : "—"}
              />

              <MetricCard
                title="Vulnerabilities"
                value={vulnerabilitiesReady ? vulnerabilities.length : "—"}
              />

              <MetricCard
                title="Critical Findings"
                value={vulnerabilitiesReady ? criticalFindings : "—"}
              />

              <MetricCard
                title="High-Criticality Assets"
                value={assetsReady ? highCriticalityAssets.length : "—"}
              />
            </div>

            <DataStatus
              isLoading={isAssetsLoading}
              errorMessage={assetsError}
              loadingMessage="Loading asset inventory..."
            />
            {assetsReady && <AssetTable assets={assets} />}

            <DataStatus
              isLoading={isVulnerabilitiesLoading}
              errorMessage={vulnerabilitiesError}
              loadingMessage="Loading vulnerability inventory..."
            />
            {vulnerabilitiesReady && (
              <VulnerabilityTable vulnerabilities={vulnerabilities} />
            )}
          </div>
        )}

        {/* Display the asset inventory management interface. */}
        {activePage === "Assets" && (
          <div className="assets-page">
            <h1>Asset Inventory</h1>

            <p>Manage and review discovered assets.</p>

            <DataStatus
              isLoading={isAssetsLoading}
              errorMessage={assetsError}
              loadingMessage="Loading asset inventory..."
            />
            {assetsReady && (
              <>
                {/* Display the asset registration form. */}
                <AssetForm onAssetCreated={handleAssetCreated} />

                {/* Display the registered asset inventory. */}
                <AssetTable
                  assets={assets}
                  enableManagement={true}
                  onCriticalityUpdate={handleAssetCriticalityUpdate}
                  onAssetDeleted={handleAssetDeleted}
                />
              </>
            )}

            {assetsReady && (
              <DataStatus
                isLoading={isVulnerabilitiesLoading}
                errorMessage={vulnerabilitiesError}
                loadingMessage="Loading vulnerability inventory..."
              />
            )}
            {assetsReady && vulnerabilitiesReady && (
              <AssetVulnerabilityManager
                assets={assets}
                vulnerabilities={vulnerabilities}
                onAssociationChanged={handleAssociationChanged}
              />
            )}
          </div>
        )}

        {/* Display the vulnerability management interface. */}
        {activePage === "Vulnerabilities" && (
          <div className="vulnerabilities-page">
            <h1>Vulnerability Management</h1>

            <p>Review and investigate discovered vulnerabilities.</p>

            <DataStatus
              isLoading={isVulnerabilitiesLoading}
              errorMessage={vulnerabilitiesError}
              loadingMessage="Loading vulnerability inventory..."
            />
            {vulnerabilitiesReady && (
              <>
                {/* Display the vulnerability registration form. */}
                <VulnerabilityForm
                  onVulnerabilityCreated={handleVulnerabilityCreated}
                />

                {/* Display the vulnerability inventory with management controls. */}
                <VulnerabilityTable
                  vulnerabilities={vulnerabilities}
                  enableManagement={true}
                  onSeverityUpdate={handleVulnerabilitySeverityUpdate}
                  onVulnerabilityDeleted={handleVulnerabilityDeleted}
                />
              </>
            )}
          </div>
        )}

        {/* Display the Risk Reports page when selected. */}
        {activePage === "Risk Reports" && (
          <div className="risk-reports-page">
            <h1>Risk Reports</h1>
            <p>Analyze asset exposure and vulnerability risk.</p>

            <DataStatus
              isLoading={isRiskLoading}
              errorMessage={riskError}
              loadingMessage="Loading risk reports..."
            />
            {riskReady && (
              <>
                <RiskSummary summary={riskSummary} />
                <RiskRankings rankings={riskRankings} />
              </>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
