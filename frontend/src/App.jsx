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
import { useEffect, useState } from "react";

// Render the main ATLAS application layout.
function App() {
  const [assets, setAssets] = useState([]);

  const [vulnerabilities, setVulnerabilities] = useState([]);

  // Store inventory-wide cybersecurity risk statistics.
  const [riskSummary, setRiskSummary] = useState(null);

  // Store prioritized cybersecurity risk reports for registered assets.
  const [riskRankings, setRiskRankings] = useState([]);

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

  // Load vulnerability inventory data when the dashboard mounts.
  useEffect(() => {
    async function fetchVulnerabilities() {
      try {
        const response = await fetch("http://127.0.0.1:8000/vulnerabilities");

        if (!response.ok) {
          throw new Error("Failed to fetch vulnerabilities");
        }

        const data = await response.json();
        setVulnerabilities(data);
      } catch (error) {
        console.error("Error loading vulnerabilities:", error);
      }
    }

    fetchVulnerabilities();
  }, []);

  // Load asset inventory data when the dashboard mounts.
  useEffect(() => {
    async function fetchAssets() {
      try {
        const response = await fetch("http://127.0.0.1:8000/assets");

        if (!response.ok) {
          throw new Error("Failed to fetch assets");
        }

        const data = await response.json();
        setAssets(data);
      } catch (error) {
        console.error("Error loading assets:", error);
      }
    }

    fetchAssets();
  }, []);

  // Load inventory-wide cybersecurity risk statistics when the application mounts.
  useEffect(() => {
    /**
     * Retrieve aggregated cybersecurity risk statistics from the backend
     * and update the application state.
     *
     * @returns {Promise<void>}
     */
    async function fetchRiskSummary() {
      try {
        // Request the inventory-wide risk statistics.
        const response = await fetch("http://127.0.0.1:8000/risk/summary");

        // Verify that the HTTP request was successful.
        if (!response.ok) {
          throw new Error("Failed to fetch risk statistics.");
        }

        // Deserialize the returned JSON response.
        const data = await response.json();

        // Update the risk summary state.
        setRiskSummary(data);
      } catch (error) {
        // Log any errors encountered while retrieving risk statistics.
        console.error("Error loading risk statistics:", error);
      }
    }

    // Execute the asynchronous risk summary request.
    fetchRiskSummary();
  }, []);

  // Load prioritized asset risk reports when the application mounts.
  useEffect(() => {
    /**
     * Retrieve prioritized cybersecurity risk reports from the backend
     * and update the asset risk rankings state.
     *
     * @returns {Promise<void>}
     */
    async function fetchRiskRankings() {
      try {
        // Request the prioritized asset risk reports.
        const response = await fetch("http://127.0.0.1:8000/risk/rankings");

        // Verify that the HTTP request was successful.
        if (!response.ok) {
          throw new Error("Error loading risk rankings.");
        }

        // Deserialize the returned JSON response.
        const data = await response.json();

        // Update the asset risk rankings state.
        setRiskRankings(data);
      } catch (error) {
        // Log any errors encountered while retrieving asset risk rankings.
        console.error("Error loading risk rankings:", error);
      }
    }

    // Execute the asynchronous asset risk rankings request.
    fetchRiskRankings();
  }, []);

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

    // Retrieve updated risk reporting data concurrently.
    const [summaryResponse, rankingsResponse] = await Promise.all([
      fetch("http://127.0.0.1:8000/risk/summary"),
      fetch("http://127.0.0.1:8000/risk/rankings"),
    ]);

    // Verify that both risk reporting requests were successful.
    if (!summaryResponse.ok || !rankingsResponse.ok) {
      throw new Error("Failed to refresh risk reporting data.");
    }

    // Deserialize the updated risk reporting data.
    const [updatedSummary, updatedRankings] = await Promise.all([
      summaryResponse.json(),
      rankingsResponse.json(),
    ]);

    // Synchronize the application risk reporting state.
    setRiskSummary(updatedSummary);
    setRiskRankings(updatedRankings);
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
    const endpoint = `http://127.0.0.1:8000/assets/${encodedHostname}`;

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

    try {
      // Retrieve updated risk reporting data concurrently.
      const [summaryResponse, rankingsResponse] = await Promise.all([
        fetch("http://127.0.0.1:8000/risk/summary"),
        fetch("http://127.0.0.1:8000/risk/rankings"),
      ]);

      // Verify that both risk reporting requests were successful.
      if (!summaryResponse.ok || !rankingsResponse.ok) {
        throw new Error("Failed to refresh risk reporting data.");
      }

      // Deserialize the updated risk reporting data.
      const [updatedSummary, updatedRankings] = await Promise.all([
        summaryResponse.json(),
        rankingsResponse.json(),
      ]);

      // Synchronize the application risk reporting state.
      setRiskSummary(updatedSummary);
      setRiskRankings(updatedRankings);
    } catch (error) {
      // Preserve the successful asset update if risk refreshing fails.
      console.error(
        "Asset updated successfully, but risk reporting data could not be refreshed:",
        error,
      );

      // Mark outdated risk reporting data as unavailable.
      setRiskSummary(null);
      setRiskRankings([]);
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
    const endpoint = `http://127.0.0.1:8000/assets/${encodedHostname}`;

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

    try {
      // Retrieve updated risk reporting data concurrently.
      const [summaryResponse, rankingsResponse] = await Promise.all([
        fetch("http://127.0.0.1:8000/risk/summary"),
        fetch("http://127.0.0.1:8000/risk/rankings"),
      ]);

      // Verify that both risk reporting requests were successful.
      if (!summaryResponse.ok || !rankingsResponse.ok) {
        throw new Error("Failed to refresh risk reporting data.");
      }

      // Deserialize the updated risk reporting data.
      const [updatedSummary, updatedRankings] = await Promise.all([
        summaryResponse.json(),
        rankingsResponse.json(),
      ]);

      // Synchronize the application risk reporting state.
      setRiskSummary(updatedSummary);
      setRiskRankings(updatedRankings);
    } catch (error) {
      // Preserve the successful deletion if risk refreshing fails.
      console.error(
        "Asset deleted successfully, but risk reporting data could not be refreshed:",
        error,
      );

      // Mark outdated risk reporting data as unavailable.
      setRiskSummary(null);
      setRiskRankings([]);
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
    const endpoint = `http://127.0.0.1:8000/vulnerabilities/${encodedCveId}`;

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

    /* ========================================
     RISK REPORT SYNCHRONIZATION
     ======================================== */

    try {
      // Retrieve updated risk reporting data concurrently.
      const [summaryResponse, rankingsResponse] = await Promise.all([
        fetch("http://127.0.0.1:8000/risk/summary"),
        fetch("http://127.0.0.1:8000/risk/rankings"),
      ]);

      // Verify that both risk reporting requests were successful.
      if (!summaryResponse.ok || !rankingsResponse.ok) {
        throw new Error("Failed to refresh risk reporting data.");
      }

      // Deserialize the updated risk reporting data.
      const [updatedSummary, updatedRankings] = await Promise.all([
        summaryResponse.json(),
        rankingsResponse.json(),
      ]);

      // Synchronize the application risk reporting state.
      setRiskSummary(updatedSummary);
      setRiskRankings(updatedRankings);
    } catch (error) {
      // Preserve the successful severity update if risk refreshing fails.
      console.error(
        "Vulnerability updated successfully, but risk reporting data could not be refreshed:",
        error,
      );

      // Mark outdated risk reporting data as unavailable.
      setRiskSummary(null);
      setRiskRankings([]);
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
    const endpoint = `http://127.0.0.1:8000/vulnerabilities/${encodedCveId}`;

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

    /* ========================================
     RISK REPORT SYNCHRONIZATION
     ======================================== */

    try {
      // Retrieve updated risk reporting data concurrently.
      const [summaryResponse, rankingsResponse] = await Promise.all([
        fetch("http://127.0.0.1:8000/risk/summary"),
        fetch("http://127.0.0.1:8000/risk/rankings"),
      ]);

      // Verify that both risk reporting requests were successful.
      if (!summaryResponse.ok || !rankingsResponse.ok) {
        throw new Error("Failed to refresh risk reporting data.");
      }

      // Deserialize the updated risk reporting data.
      const [updatedSummary, updatedRankings] = await Promise.all([
        summaryResponse.json(),
        rankingsResponse.json(),
      ]);

      // Synchronize the application risk reporting state.
      setRiskSummary(updatedSummary);
      setRiskRankings(updatedRankings);
    } catch (error) {
      // Preserve the successful deletion if risk refreshing fails.
      console.error(
        "Vulnerability deleted successfully, but risk reporting data could not be refreshed:",
        error,
      );

      // Mark outdated risk reporting data as unavailable.
      setRiskSummary(null);
      setRiskRankings([]);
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
      // Retrieve updated risk reporting data concurrently.
      const [summaryResponse, rankingsResponse] = await Promise.all([
        fetch("http://127.0.0.1:8000/risk/summary"),
        fetch("http://127.0.0.1:8000/risk/rankings"),
      ]);

      // Verify that both risk reporting requests were successful.
      if (!summaryResponse.ok || !rankingsResponse.ok) {
        throw new Error("Failed to refresh risk reporting data.");
      }

      // Deserialize the updated risk reporting data.
      const [updatedSummary, updatedRankings] = await Promise.all([
        summaryResponse.json(),
        rankingsResponse.json(),
      ]);

      // Synchronize the application risk reporting state.
      setRiskSummary(updatedSummary);
      setRiskRankings(updatedRankings);
    } catch (error) {
      // Mark outdated risk reporting data as unavailable.
      setRiskSummary(null);
      setRiskRankings([]);

      // Record the unsuccessful risk synchronization operation.
      console.error(
        "Association changed successfully, but risk reporting data could not be refreshed:",
        error,
      );

      // Propagate synchronization failure while preserving the original error.
      throw new Error(
        "Association saved, but risk reporting data could not be refreshed.",
        { cause: error },
      );
    }
  }

  return (
    <div className="app-layout">
      {/* Display the application sidebar and share navigation state. */}
      <Sidebar activePage={activePage} setActivePage={setActivePage} />

      <main>
        {/* Display dashboard content only when Dashboard is selected. */}
        {activePage === "Dashboard" && (
          <div className="dashboard-content">
            <h1>ATLAS</h1>
            <h2>Cybersecurity Risk Management Platform</h2>
            <p>Security Operations Dashboard</p>

            <div className="metrics-grid">
              <MetricCard title="Total Assets" value={assets.length} />

              <MetricCard
                title="Vulnerabilities"
                value={vulnerabilities.length}
              />

              <MetricCard
                title="Critical Findings"
                value={criticalFindings.length}
              />

              <MetricCard
                title="High-Criticality Assets"
                value={highCriticalityAssets.length}
              />
            </div>

            <AssetTable assets={assets} />

            <VulnerabilityTable vulnerabilities={vulnerabilities} />
          </div>
        )}

        {/* Display the asset inventory management interface. */}
        {activePage === "Assets" && (
          <div className="assets-page">
            <h1>Asset Inventory</h1>

            <p>Manage and review discovered assets.</p>

            {/* Display the asset registration form. */}
            <AssetForm onAssetCreated={handleAssetCreated} />

            {/* Display the registered asset inventory. */}
            <AssetTable
              assets={assets}
              enableManagement={true}
              onCriticalityUpdate={handleAssetCriticalityUpdate}
              onAssetDeleted={handleAssetDeleted}
            />

            {/* Display the asset vulnerability association manager. */}
            <AssetVulnerabilityManager
              assets={assets}
              vulnerabilities={vulnerabilities}
              onAssociationChanged={handleAssociationChanged}
            />
          </div>
        )}

        {/* Display the vulnerability management interface. */}
        {activePage === "Vulnerabilities" && (
          <div className="vulnerabilities-page">
            <h1>Vulnerability Management</h1>

            <p>Review and investigate discovered vulnerabilities.</p>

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
          </div>
        )}

        {/* Display the Risk Reports page when selected. */}
        {activePage === "Risk Reports" && (
          <div className="risk-reports-page">
            <h1>Risk Reports</h1>
            <p>Analyze asset exposure and vulnerability risk.</p>

            {/* Display the calculated cybersecurity risk statistics. */}
            <RiskSummary summary={riskSummary} />

            {/* Display prioritized asset risk reports. */}
            <RiskRankings rankings={riskRankings} />
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
