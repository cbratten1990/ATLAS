# ATLAS — Cybersecurity Risk Management Platform

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-Frontend-61DAFB?logo=react&logoColor=black)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-ORM-D71F00)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-313%20Passing-brightgreen)
![Type Checking](https://img.shields.io/badge/Type%20Checking-mypy-blue)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)
![Code Quality](https://img.shields.io/badge/Code%20Quality-Ruff-blueviolet)

ATLAS is a full-stack cybersecurity risk management platform designed to
centralize asset inventory, vulnerability management, and risk-based
security prioritization.

The application enables users to register infrastructure assets, maintain
vulnerability records, establish asset-vulnerability relationships, and
calculate risk assessments based on asset criticality and vulnerability
severity.

ATLAS was developed as a cybersecurity and software engineering portfolio
project emphasizing modular architecture, relational database design,
REST API development, automated testing, input validation, and secure
development practices.

> ATLAS is designed for local, single-user operation and educational
> demonstration. It is not intended for production deployment or use
> as an automated vulnerability scanner.

## Application Preview

![ATLAS Risk Reports](docs/screenshots/risk-reports.png)

_Risk assessment dashboard displaying inventory-wide risk distribution
and assets prioritized by their highest individual risk score._

## Table of Contents

- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Technology Stack](#technology-stack)
- [Risk Assessment Methodology](#risk-assessment-methodology)
- [Installation and Setup](#installation-and-setup)
- [Demonstration Environment](#demonstration-environment)
- [API Reference](#api-reference)
- [Project Structure](#project-structure)
- [Testing and Quality Assurance](#testing-and-quality-assurance)
- [Security Considerations](#security-considerations)
- [Application Screenshots](#application-screenshots)
- [Future Development](#future-development)
- [License](#license)

## Key Features

### Asset Inventory Management

- Register, retrieve, update, and delete infrastructure assets.
- Support IPv4 and IPv6 address validation.
- Classify assets using four criticality levels.
- Search assets by hostname.
- Filter assets by criticality.
- Sort inventory records through the frontend.
- Persist asset records in a relational database.

### Vulnerability Management

- Register and maintain CVE-formatted vulnerability records.
- Validate vulnerability identifiers and descriptions.
- Classify vulnerabilities using four severity levels.
- Update vulnerability severity.
- Search, filter, and sort vulnerability records.
- Remove vulnerability records and their associated relationships.

CVE identifiers are validated for format. ATLAS does not independently
verify vulnerability existence against an external CVE database.

### Asset-Vulnerability Associations

- Establish many-to-many relationships between assets and vulnerabilities.
- Associate multiple vulnerabilities with an individual asset.
- Associate a vulnerability with multiple assets.
- Retrieve vulnerabilities associated with a selected asset.
- Prevent duplicate associations.
- Remove individual associations without deleting the underlying records.

### Risk Assessment and Prioritization

- Calculate individual asset-vulnerability risk scores.
- Classify calculated risk into four risk levels.
- Generate individual asset risk reports.
- Generate inventory-wide risk reports.
- Aggregate risk assessment statistics.
- Rank assets by their highest individual risk score.
- Distinguish unassessed assets from assets with calculated low risk.

### Interactive Frontend

- Centralized security operations dashboard.
- Dedicated asset and vulnerability management interfaces.
- Interactive asset-vulnerability association manager.
- Risk summary and asset ranking reports.
- Color-coded criticality, severity, and risk classifications.
- Loading, error, and empty-state handling.
- Confirmation controls for destructive operations.
- Automatic risk report refresh following successful inventory changes.

### Database and Application Reliability

- Automatic database initialization during API startup.
- Persistent SQLite storage.
- Foreign key enforcement.
- Composite primary key protection for association records.
- Repository-based database access.
- Transaction rollback following repository commit failures.
- Idempotent demonstration dataset initialization.
- Atomic demonstration data insertion with collision protection.

## System Architecture

ATLAS uses a modular architecture that separates presentation,
API communication, business logic, database access, and persistence.

![ATLAS System Architecture](docs/architecture/system-architecture.svg)

### Architectural Components

| Layer        | Responsibility                                                                      |
| ------------ | ----------------------------------------------------------------------------------- |
| Presentation | React components, user interaction, application state, and visualization            |
| API          | REST endpoints, request validation, response serialization, and HTTP error handling |
| Domain       | Asset models, vulnerability models, and risk assessment logic                       |
| Data Access  | Repository operations, ORM models, database sessions, and transactions              |
| Persistence  | Relational storage of assets, vulnerabilities, and associations                     |

### Architectural Principles

- Separation of concerns between application layers.
- Repository pattern for encapsulating database operations.
- Dependency injection for API database sessions.
- Independent domain-level risk calculation logic.
- Explicit validation at API and domain boundaries.
- Modular frontend components with centralized API configuration.
- Isolated test databases for automated verification.

The frontend communicates with the backend through HTTP requests and
JSON responses. Database access is performed by the backend rather than
directly by the browser.

## Technology Stack

### Backend

| Technology | Purpose                                       |
| ---------- | --------------------------------------------- |
| Python     | Application and business logic                |
| FastAPI    | REST API framework                            |
| Pydantic   | Data validation and serialization             |
| SQLAlchemy | Object-relational mapping and database access |
| SQLite     | Relational database persistence               |
| Uvicorn    | ASGI application server                       |
| Hatchling  | Python package build backend                  |
| uv         | Python environment and dependency management  |

### Frontend

| Technology | Purpose                                         |
| ---------- | ----------------------------------------------- |
| JavaScript | Frontend application logic                      |
| React      | Component-based user interface                  |
| Vite       | Development server and production build tooling |
| CSS        | Application styling and layout                  |
| npm        | Frontend dependency management                  |

### Testing and Development

| Technology | Purpose                                      |
| ---------- | -------------------------------------------- |
| pytest     | Automated backend regression testing         |
| Ruff       | Python linting and formatting                |
| mypy       | Static Python type checking                  |
| ESLint     | JavaScript linting                           |
| Prettier   | Frontend source formatting                   |
| pip-audit  | Python dependency vulnerability auditing     |
| npm audit  | JavaScript dependency vulnerability auditing |
| Gitleaks   | Secret detection                             |
| Git        | Version control                              |

## Risk Assessment Methodology

ATLAS implements a deterministic risk assessment model that combines
asset criticality with vulnerability severity.

### Classification Weights

| Classification | Weight |
| -------------- | -----: |
| Low            |      1 |
| Medium         |      2 |
| High           |      3 |
| Critical       |      4 |

### Risk Score Calculation

```text
Risk Score = Asset Criticality Weight × Vulnerability Severity Weight
```

Calculated risk scores range from 1 to 16.

### Risk Matrix

| Asset Criticality | Low Severity | Medium Severity | High Severity | Critical Severity |
| ----------------- | -----------: | --------------: | ------------: | ----------------: |
| Low               |            1 |               2 |             3 |                 4 |
| Medium            |            2 |               4 |             6 |                 8 |
| High              |            3 |               6 |             9 |                12 |
| Critical          |            4 |               8 |            12 |                16 |

### Risk Classification

| Score Range | Risk Level |
| ----------- | ---------- |
| 1–3         | Low        |
| 4–5         | Medium     |
| 6–9         | High       |
| 10–16       | Critical   |

### Example Assessment

Consider a high-criticality production web server associated with a
critical-severity vulnerability.

```text
Asset Criticality:       HIGH     = 3
Vulnerability Severity:  CRITICAL = 4

Risk Score = 3 × 4
Risk Score = 12

Risk Classification: CRITICAL
```

### Asset Prioritization

An asset may have multiple individual vulnerability assessments.

The frontend risk rankings prioritize each asset according to its
highest individual risk score. This highlights assets containing
particularly significant security findings.

Assets without associated vulnerabilities are classified as
**unassessed**, rather than automatically classified as low risk.

An unassessed asset is not necessarily a secure asset.

### Methodology Limitations

The ATLAS risk model is a simplified, custom prioritization methodology
intended for educational and demonstration purposes.

It is not a CVSS implementation and does not incorporate exploit
probability, threat intelligence, compensating controls, business impact
analysis, or environmental scoring.

## Installation and Setup

### Prerequisites

Install the following tools before configuring ATLAS:

- [Python](https://www.python.org/) 3.12 or newer.
- [uv](https://docs.astral.sh/uv/).
- [Node.js](https://nodejs.org/) compatible with the frontend dependencies.
- npm.
- [Git](https://git-scm.com/).

### Verified Development Environment

ATLAS was developed and tested using the following environment:

| Component        | Version |
| ---------------- | ------- |
| Operating System | Windows |
| Python           | 3.14.7  |
| uv               | 0.13.6  |
| Node.js          | 26.13.0 |
| npm              | 11.20.0 |
| Git              | 2.56.1  |

Python 3.12 is the declared minimum Python version. The versions above
describe the verified development environment rather than a guarantee
of compatibility with every other environment.

### 1. Obtain the Repository

Clone the repository using its GitHub clone URL and navigate to the
project root.

```text
git clone https://github.com/cbratten1990/ATLAS.git
cd ATLAS
```

### 2. Install Backend Dependencies

From the project root:

```powershell
uv sync --locked
```

This creates the Python environment and installs dependencies using
the committed `uv.lock` file.

### 3. Install Frontend Dependencies

```powershell
cd frontend
npm ci
cd ..
```

The `npm ci` command installs frontend dependencies using the committed
`package-lock.json` file.

### 4. Start the Backend

Open a terminal from the project root:

```powershell
uv run uvicorn atlas.api.main:app --host 127.0.0.1 --port 8000
```

The application automatically initializes its database during startup.

When started from the project root, the default SQLite database is
created as `atlas.db` in that directory.

Existing database records are preserved during initialization.

### 5. Start the Frontend

Open a second terminal from the project root:

```powershell
cd frontend
npm run dev
```

### 6. Access the Application

| Service               | Address                            |
| --------------------- | ---------------------------------- |
| ATLAS Frontend        | http://localhost:5173              |
| REST API              | http://127.0.0.1:8000              |
| Swagger Documentation | http://127.0.0.1:8000/docs         |
| ReDoc Documentation   | http://127.0.0.1:8000/redoc        |
| OpenAPI Specification | http://127.0.0.1:8000/openapi.json |
| Health Endpoint       | http://127.0.0.1:8000/health       |

The health endpoint should return:

```json
{
  "status": "healthy"
}
```

### Frontend Configuration

The frontend uses the following default backend address:

```text
http://127.0.0.1:8000
```

An optional environment configuration example is provided at:

```text
frontend/.env.example
```

To override the backend address, create a local frontend `.env` file
containing:

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000
```

Restart the frontend development server after modifying its environment
configuration.

Variables prefixed with `VITE_` are exposed to frontend code and must
never contain passwords, API secrets, or other confidential information.

## Demonstration Environment

ATLAS includes a synthetic demonstration dataset designed to showcase
the application's functionality without requiring real infrastructure
or vulnerability information.

### Demonstration Dataset

| Record Type                      | Count |
| -------------------------------- | ----: |
| Infrastructure assets            |    15 |
| Vulnerability records            |    12 |
| Asset-vulnerability associations |    25 |
| Individual risk assessments      |    25 |

The dataset includes simulated domain controllers, database servers,
web servers, workstations, network infrastructure, and development
systems.

Both IPv4 and IPv6 addresses are represented.

### Demonstration Risk Distribution

| Risk Level | Assessments |
| ---------- | ----------: |
| Critical   |           5 |
| High       |          13 |
| Medium     |           1 |
| Low        |           6 |
| **Total**  |      **25** |

All demonstration vulnerabilities are explicitly identified as synthetic.
Their CVE-formatted identifiers and descriptions are illustrative and
must not be interpreted as verified vulnerability intelligence.

### Seed the Demonstration Database

From the project root:

```powershell
uv run python scripts/seed_demo.py
```

The script displays the target database location and requests
confirmation before inserting demonstration records.

To execute without an interactive confirmation:

```powershell
uv run python scripts/seed_demo.py --yes
```

Review the target database location before using the non-interactive
option.

### Demonstration Seeding Behavior

The seeding implementation:

- Validates the demonstration dataset before inserting records.
- Detects duplicate identifiers and association definitions.
- Validates association references.
- Preserves existing matching records.
- Preserves unrelated database records.
- Rejects conflicting records.
- Inserts demonstration data within a single transaction.
- Rolls back demonstration data changes if insertion fails.
- Supports repeated execution without duplicating records.

The demonstration script does not delete or overwrite existing records.

### Isolated Demonstration Database

An isolated database is recommended when an existing development
database contains records that should remain separate.

The following PowerShell commands create a separate demonstration
directory on Windows.

Run these commands from the project root after installing dependencies:

```powershell
$atlasRoot = (Get-Location).Path

$demoDirectory = Join-Path $env:LOCALAPPDATA "ATLAS\demo"

New-Item -ItemType Directory -Path $demoDirectory -Force

Set-Location $demoDirectory

& "$atlasRoot\.venv\Scripts\python.exe" `
    "$atlasRoot\scripts\seed_demo.py"
```

After confirming the demonstration data has been initialized, start the
backend from the same demonstration directory:

```powershell
& "$atlasRoot\.venv\Scripts\python.exe" `
    -m uvicorn atlas.api.main:app `
    --host 127.0.0.1 `
    --port 8000
```

The database is created relative to the backend process's working
directory.

Start the frontend from the repository's `frontend` directory in a
separate terminal.

Do not run two backend instances on the same port simultaneously.

## API Reference

ATLAS exposes 18 application API operations across asset management,
vulnerability management, relationship management, risk assessment,
and application health.

Interactive documentation is available through Swagger UI at:

```text
http://127.0.0.1:8000/docs
```

### Asset Management

| Method | Endpoint             | Description                  |
| ------ | -------------------- | ---------------------------- |
| GET    | `/assets`            | Retrieve asset inventory     |
| POST   | `/assets`            | Register an asset            |
| GET    | `/assets/{hostname}` | Retrieve an individual asset |
| PATCH  | `/assets/{hostname}` | Update asset criticality     |
| DELETE | `/assets/{hostname}` | Delete an asset              |

The asset inventory endpoint supports filtering by criticality.

### Vulnerability Management

| Method | Endpoint                    | Description                          |
| ------ | --------------------------- | ------------------------------------ |
| GET    | `/vulnerabilities`          | Retrieve vulnerability inventory     |
| POST   | `/vulnerabilities`          | Register a vulnerability             |
| GET    | `/vulnerabilities/{cve_id}` | Retrieve an individual vulnerability |
| PATCH  | `/vulnerabilities/{cve_id}` | Update vulnerability severity        |
| DELETE | `/vulnerabilities/{cve_id}` | Delete a vulnerability               |

The vulnerability inventory endpoint supports filtering by severity.

### Asset-Vulnerability Associations

| Method | Endpoint                                      | Description                         |
| ------ | --------------------------------------------- | ----------------------------------- |
| GET    | `/assets/{hostname}/vulnerabilities`          | Retrieve associated vulnerabilities |
| POST   | `/assets/{hostname}/vulnerabilities/{cve_id}` | Associate a vulnerability           |
| DELETE | `/assets/{hostname}/vulnerabilities/{cve_id}` | Remove an association               |

### Risk Assessment

| Method | Endpoint                  | Description                                |
| ------ | ------------------------- | ------------------------------------------ |
| GET    | `/risk/assets/{hostname}` | Retrieve an individual asset risk report   |
| GET    | `/risk/assets`            | Retrieve inventory-wide asset risk reports |
| GET    | `/risk/summary`           | Retrieve aggregate risk statistics         |
| GET    | `/risk/rankings`          | Retrieve ranked asset risk reports         |

### Application Health

| Method | Endpoint  | Description             |
| ------ | --------- | ----------------------- |
| GET    | `/health` | Verify API availability |

### Example Asset Registration

**Endpoint:** `POST /assets`

```json
{
  "hostname": "EXAMPLE-WEB-01",
  "ip_address": "192.0.2.10",
  "criticality": "HIGH"
}
```

### Example Vulnerability Registration

**Endpoint:** `POST /vulnerabilities`

```json
{
  "cve_id": "CVE-2026-99999999",
  "description": "Synthetic example: illustrative application vulnerability.",
  "severity": "CRITICAL"
}
```

The example vulnerability is synthetic and is not a verified CVE record.

### Example Vulnerability Association

**Endpoint:**

```text
POST /assets/EXAMPLE-WEB-01/vulnerabilities/CVE-2026-99999999
```

### Example Risk Summary

The demonstration dataset produces the following aggregate risk summary:

```json
{
  "total_assets": 15,
  "total_assessments": 25,
  "critical": 5,
  "high": 13,
  "medium": 1,
  "low": 6
}
```

The OpenAPI documentation provides detailed request schemas, response
schemas, and interactive endpoint execution.

## Project Structure

```text
ATLAS/
├── docs/
│   ├── architecture/
│   │   └── system-architecture.svg
│   └── screenshots/
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   ├── config/
│   │   ├── App.css
│   │   ├── App.jsx
│   │   ├── index.css
│   │   └── main.jsx
│   ├── .env.example
│   ├── eslint.config.js
│   ├── index.html
│   ├── package.json
│   ├── package-lock.json
│   └── vite.config.js
├── scripts/
│   └── seed_demo.py
├── src/
│   └── atlas/
│       ├── api/
│       │   ├── routes/
│       │   │   ├── assets.py
│       │   │   ├── risk.py
│       │   │   └── vulnerabilities.py
│       │   ├── dependencies.py
│       │   ├── main.py
│       │   ├── parameters.py
│       │   ├── risk_adapter.py
│       │   └── schemas.py
│       ├── assets.py
│       ├── database.py
│       ├── demo_data.py
│       ├── demo_seed.py
│       ├── py.typed
│       ├── repositories.py
│       ├── risk.py
│       └── vulnerabilities.py
├── tests/
├── .gitignore
├── LICENSE
├── README.md
├── SECURITY.md
├── pyproject.toml
└── uv.lock
```

### Backend Module Responsibilities

| Module                | Responsibility                                         |
| --------------------- | ------------------------------------------------------ |
| `assets.py`           | Asset domain models and validation                     |
| `vulnerabilities.py`  | Vulnerability domain models and validation             |
| `risk.py`             | Risk scoring, classification, reporting, and ranking   |
| `database.py`         | ORM models, database configuration, and initialization |
| `repositories.py`     | Database access and transaction management             |
| `demo_data.py`        | Synthetic demonstration dataset definitions            |
| `demo_seed.py`        | Dataset validation and transactional seeding           |
| `api/main.py`         | Application configuration and lifecycle management     |
| `api/dependencies.py` | Database session dependency injection                  |
| `api/parameters.py`   | Shared API path parameter validation                   |
| `api/schemas.py`      | API request and response schemas                       |
| `api/risk_adapter.py` | Adaptation of persisted records for risk assessment    |
| `api/routes/`         | REST API endpoint implementations                      |

## Testing and Quality Assurance

ATLAS includes 313 automated backend regression tests covering
domain logic, API behavior, database operations, security validation,
and application reliability.

### Automated Test Areas

- Asset domain validation.
- Vulnerability domain validation.
- Risk score calculation and classification.
- Asset risk reporting and prioritization.
- Database persistence and relational integrity.
- Repository operations and transaction rollback.
- Asset-vulnerability relationship management.
- REST API operations and error responses.
- API input validation and security regression testing.
- CORS configuration.
- Database initialization and application lifecycle.
- Demonstration dataset validation and transactional seeding.

The test suite includes 48 dedicated API security regression tests.

### Run the Backend Test Suite

From the project root:

```powershell
uv run python -m pytest tests/ -q
```

Expected result for the documented test baseline:

```text
313 passed
```

### Backend Linting

```powershell
uv run ruff check .
```

### Backend Formatting Verification

```powershell
uv run ruff format --check .
```

### Static Type Checking

```powershell
uv run mypy src tests scripts
```

### Python Dependency Auditing

```powershell
uv run pip-audit
```

### Frontend Quality Checks

From the project root:

```powershell
cd frontend

npx prettier --check src

npm run lint

npm run build

npm audit

cd ..
```

### Secret Detection

With Gitleaks installed, scan the repository's Git history:

```powershell
gitleaks git . --redact --log-opts="--all"
```

Dependency audits and secret detection results are point-in-time
assessments and do not guarantee the absence of vulnerabilities or
sensitive information.

### Quality Assurance Approach

ATLAS development incorporates:

- Automated regression testing.
- Isolated temporary test databases.
- Positive and negative input validation tests.
- Boundary condition testing.
- Transaction failure and rollback verification.
- Explicit Python type annotations.
- Static type checking of application and test code.
- Consistent source formatting.
- Dependency vulnerability auditing.
- Manual frontend and API integration verification.
- Fresh database initialization testing.
- Demonstration dataset integrity verification.

The documented test count represents passing test cases, not a measured
code coverage percentage.

Frontend verification currently consists of linting, formatting checks,
build validation, and manual integration testing.

## Security Considerations

ATLAS incorporates security-conscious development practices appropriate
for its local educational and portfolio scope.

### Implemented Security Controls

- Strict API request validation.
- IPv4 and IPv6 address validation.
- CVE identifier format and length restrictions.
- Hostname and description length restrictions.
- Rejection of unexpected request body fields.
- Explicit criticality and severity classifications.
- Parameterized ORM-based database operations.
- Foreign key enforcement.
- Duplicate association protection.
- Transaction rollback handling.
- Restricted CORS configuration.
- Disabled CORS credential support.
- Loopback-oriented backend startup configuration.
- Minimal health endpoint information.
- Disabled SQL statement echo logging.
- Dependency vulnerability auditing.
- Git secret detection.
- Exclusion of local databases and environment files from version control.

### Security Limitations

ATLAS does not currently implement:

- User authentication.
- Role-based authorization.
- Multi-user access controls.
- Production TLS configuration.
- API rate limiting.
- Comprehensive request body size limits.
- Security audit logging.
- Database encryption.
- Automated vulnerability intelligence ingestion.
- Production-grade concurrency management.

CORS is a browser security mechanism and is not a substitute for
authentication or authorization.

ATLAS should remain within a trusted local environment and should not
be exposed directly to untrusted networks or the public internet.

For additional security documentation and responsible reporting
guidance, see [SECURITY.md](SECURITY.md).

## Application Screenshots

### Security Operations Dashboard

![ATLAS Dashboard](docs/screenshots/dashboard.png)

Centralized overview of registered assets, vulnerability records,
critical risk findings, and high-criticality infrastructure.

### Asset Management

![ATLAS Asset Management](docs/screenshots/assets.png)

Asset registration, inventory management, search, filtering, sorting,
and criticality management.

### Vulnerability Management

![ATLAS Vulnerability Management](docs/screenshots/vulnerabilities.png)

Vulnerability registration, CVE-formatted identifiers, severity
management, and searchable vulnerability inventory.

### Asset-Vulnerability Associations

![ATLAS Asset Associations](docs/screenshots/asset-associations.png)

Interactive management of many-to-many relationships between
infrastructure assets and vulnerability records.

### Risk Assessment Reports

![ATLAS Risk Reports](docs/screenshots/risk-reports.png)

Inventory-wide risk distribution and prioritized asset rankings
based on calculated risk assessments.

### Interactive API Documentation

![ATLAS API Documentation](docs/screenshots/api-documentation.png)

Automatically generated OpenAPI documentation providing interactive
access to the application's REST API operations.

## Future Development

Potential enhancements beyond the current release include:

- Authentication and role-based authorization.
- Multi-user deployment support.
- PostgreSQL database support.
- Database schema migration management.
- Automated vulnerability intelligence ingestion.
- CVSS integration.
- Threat-informed risk prioritization.
- Historical risk tracking.
- Report generation and data export.
- Automated frontend testing.
- Containerized deployment.
- Continuous integration and automated security scanning.
- Expanded operational logging and monitoring.

These capabilities are potential future enhancements and are not
represented as implemented features.

## License

ATLAS is licensed under the MIT License.

Copyright (c) 2026 Cameron Bratten.

See the [LICENSE](LICENSE) file for the complete license terms.
