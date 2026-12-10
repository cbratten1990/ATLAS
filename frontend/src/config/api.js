/**
 * Centralized API configuration for the ATLAS frontend.
 *
 * Provides a configurable backend base URL and reusable endpoint
 * construction for communication with the ATLAS REST API.
 */

// =============================================================================
// API CONFIGURATION
// =============================================================================

/** @type {string} */
const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";

/** @type {string} */
export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL?.trim() || DEFAULT_API_BASE_URL
).replace(/\/+$/, "");

// =============================================================================
// API URL UTILITIES
// =============================================================================

/**
 * Construct an absolute URL for an ATLAS API endpoint.
 *
 * @param {string} path - Relative API endpoint path.
 * @returns {string} Complete API endpoint URL.
 */
export function buildApiUrl(path) {
  /** @type {string} */
  const normalizedPath = path.replace(/^\/+/, "");

  return `${API_BASE_URL}/${normalizedPath}`;
}
