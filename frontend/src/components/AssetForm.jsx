import { useState } from "react";
import { buildApiUrl } from "../config/api.js";

/* ========================================
   TYPE DEFINITIONS
   ======================================== */

/**
 * Represent the information required to register a new asset.
 *
 * @typedef {Object} AssetFormData
 * @property {string} hostname - Hostname of the registered asset.
 * @property {string} ip_address - IPv4 or IPv6 address of the asset.
 * @property {"LOW"|"MEDIUM"|"HIGH"|"CRITICAL"} criticality - Asset criticality classification.
 */

/**
 * Represent an individual backend validation error.
 *
 * @typedef {Object} ValidationError
 * @property {(string|number)[]} loc - Location of the invalid field.
 * @property {string} msg - Description of the validation failure.
 */

/* ========================================
   API CONFIGURATION
   ======================================== */

// Define the backend endpoint used to register assets.
/** @type {string} */
const ASSETS_API_URL = buildApiUrl("/assets");

/* ========================================
   ERROR HANDLING HELPERS
   ======================================== */

/**
 * Extract a readable error message from a failed API response.
 *
 * Support both standard FastAPI error messages and structured
 * Pydantic validation errors.
 *
 * @param {Response} response - Failed backend HTTP response.
 * @returns {Promise<string>} Human-readable error message.
 */
async function getErrorMessage(response) {
  try {
    const data = await response.json();

    // Handle standard FastAPI error messages.
    if (typeof data.detail === "string") {
      return data.detail;
    }

    // Handle structured Pydantic validation errors.
    if (Array.isArray(data.detail)) {
      /** @type {ValidationError[]} */
      const validationErrors = data.detail;

      return validationErrors
        .map((error) => {
          const field = error.loc.slice(1).join(".");
          return `${field}: ${error.msg}`;
        })
        .join("; ");
    }
  } catch {
    // Fall back to a generic message for unexpected response formats.
  }

  return `Asset registration failed (HTTP ${response.status}).`;
}

/* ========================================
   ASSET FORM COMPONENT
   ======================================== */

/**
 * Display a functional asset registration form within ATLAS.
 *
 * Collect asset information, submit registration requests,
 * display submission feedback, and notify the parent component
 * when a new asset has been successfully registered.
 *
 * @param {Object} props - Component properties.
 * @param {(asset: AssetFormData) => Promise<void>} props.onAssetCreated - Successful registration callback.
 * @returns {import("react").ReactElement}
 */
function AssetForm({ onAssetCreated }) {
  // Store the hostname entered by the user.
  const [hostname, setHostname] = useState("");

  // Store the IPv4 or IPv6 address entered by the user.
  const [ipAddress, setIpAddress] = useState("");

  // Store the selected asset criticality classification.
  const [criticality, setCriticality] = useState(
    /** @type {AssetFormData["criticality"]} */ ("MEDIUM"),
  );

  // Track whether an asset registration request is in progress.
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Store feedback from unsuccessful registration attempts.
  const [errorMessage, setErrorMessage] = useState("");

  // Store feedback from successful registration attempts.
  const [successMessage, setSuccessMessage] = useState("");

  /**
   * Submit a new asset registration request to the ATLAS backend.
   *
   * Validate required input, prevent duplicate submissions,
   * process backend responses, and reset the form after
   * successful asset registration.
   *
   * @param {import("react").FormEvent<HTMLFormElement>} event - Form submission event.
   * @returns {Promise<void>}
   */
  async function handleSubmit(event) {
    // Prevent the browser from reloading the application.
    event.preventDefault();

    // Prevent overlapping asset registration requests.
    if (isSubmitting) {
      return;
    }

    // Clear feedback from previous registration attempts.
    setErrorMessage("");
    setSuccessMessage("");

    // Normalize user input before constructing the request.
    /** @type {AssetFormData} */
    const assetData = {
      hostname: hostname.trim(),
      ip_address: ipAddress.trim(),
      criticality,
    };

    // Reject empty or whitespace-only required fields.
    if (!assetData.hostname || !assetData.ip_address) {
      setErrorMessage("Hostname and IP address are required.");
      return;
    }

    // Disable submission controls while the request is active.
    setIsSubmitting(true);

    try {
      // Submit the asset registration request to the backend.
      /** @type {Response} */
      const response = await fetch(ASSETS_API_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(assetData),
      });

      // Extract backend error details when registration fails.
      if (!response.ok) {
        throw new Error(await getErrorMessage(response));
      }

      // Deserialize the successfully registered asset.
      /** @type {AssetFormData} */
      const createdAsset = await response.json();

      // Reset the form after successful registration.
      setHostname("");
      setIpAddress("");
      setCriticality("MEDIUM");

      // Display confirmation of successful asset registration.
      setSuccessMessage(
        `Asset "${createdAsset.hostname}" registered successfully.`,
      );

      // Notify the parent component and refresh dependent data.
      try {
        await onAssetCreated(createdAsset);
      } catch (error) {
        console.error("Error refreshing application data:", error);

        setErrorMessage(
          "Asset registered successfully, but application data could not be fully refreshed.",
        );
      }
    } catch (error) {
      // Display registration failures without discarding user input.
      setErrorMessage(
        error instanceof Error
          ? error.message
          : "An unexpected asset registration error occurred.",
      );
    } finally {
      // Restore submission controls after the request finishes.
      setIsSubmitting(false);
    }
  }

  // Render the asset registration form.
  return (
    <section className="asset-form-section">
      <h2>Register New Asset</h2>
      <p>Add a new asset to the ATLAS cybersecurity inventory.</p>

      <form className="asset-form" onSubmit={handleSubmit}>
        {/* Collect the asset hostname. */}
        <div className="asset-form-field">
          <label htmlFor="asset-hostname">Hostname</label>

          <input
            id="asset-hostname"
            name="hostname"
            type="text"
            placeholder="e.g. WEB-SERVER-02"
            value={hostname}
            onChange={(event) => setHostname(event.target.value)}
            disabled={isSubmitting}
            required
          />
        </div>

        {/* Collect the asset IP address. */}
        <div className="asset-form-field">
          <label htmlFor="asset-ip-address">IP Address</label>

          <input
            id="asset-ip-address"
            name="ip_address"
            type="text"
            placeholder="e.g. 192.168.1.50"
            value={ipAddress}
            onChange={(event) => setIpAddress(event.target.value)}
            disabled={isSubmitting}
            required
          />
        </div>

        {/* Collect the asset criticality classification. */}
        <div className="asset-form-field">
          <label htmlFor="asset-criticality">Criticality</label>

          <select
            id="asset-criticality"
            name="criticality"
            value={criticality}
            onChange={(event) =>
              setCriticality(
                /** @type {AssetFormData["criticality"]} */ (
                  event.target.value
                ),
              )
            }
            disabled={isSubmitting}
            required
          >
            <option value="LOW">Low</option>
            <option value="MEDIUM">Medium</option>
            <option value="HIGH">High</option>
            <option value="CRITICAL">Critical</option>
          </select>
        </div>

        {/* Provide the asset registration submission control. */}
        <button
          type="submit"
          className="asset-form-submit"
          disabled={isSubmitting}
        >
          {isSubmitting ? "Registering..." : "Register Asset"}
        </button>
      </form>

      {/* Display feedback from unsuccessful registration attempts. */}
      {errorMessage && (
        <p className="asset-form-error" role="alert">
          {errorMessage}
        </p>
      )}

      {/* Display confirmation of successful asset registration. */}
      {successMessage && (
        <p className="asset-form-success" role="status">
          {successMessage}
        </p>
      )}
    </section>
  );
}

export default AssetForm;
