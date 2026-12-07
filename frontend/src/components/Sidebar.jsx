/**
 * Render the application sidebar and handle page navigation.
 *
 * @param {Object} props - Sidebar component properties.
 * @param {string} props.activePage - Currently selected application page.
 * @param {Function} props.setActivePage - Updates the selected page.
 */
function Sidebar({ activePage, setActivePage }) {
  return (
    <aside className="sidebar">
      <h2>ATLAS</h2>

      <nav aria-label="Main navigation">
        <ul>
          <li>
            <button
              className={activePage === "Dashboard" ? "active" : ""}
              onClick={() => setActivePage("Dashboard")}
            >
              Dashboard
            </button>
          </li>

          <li>
            <button
              className={activePage === "Assets" ? "active" : ""}
              onClick={() => setActivePage("Assets")}
            >
              Assets
            </button>
          </li>

          <li>
            <button
              className={activePage === "Vulnerabilities" ? "active" : ""}
              onClick={() => setActivePage("Vulnerabilities")}
            >
              Vulnerabilities
            </button>
          </li>

          <li>
            <button
              className={activePage === "Risk Reports" ? "active" : ""}
              onClick={() => setActivePage("Risk Reports")}
            >
              Risk Reports
            </button>
          </li>
        </ul>
      </nav>

      <p>Selected: {activePage}</p>
    </aside>
  );
}

export default Sidebar;
