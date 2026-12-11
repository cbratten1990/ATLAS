# ATLAS Security Policy

## Security Overview

ATLAS is a cybersecurity asset inventory, vulnerability management,
and risk assessment application designed for local development,
educational use, and technical demonstration.

Security considerations are incorporated throughout the application
architecture, including API input validation, database integrity,
dependency management, repository hygiene, demonstration data
management, and automated regression testing.

ATLAS v1.0 is intended for trusted, single-user environments and is
not designed for production deployment or exposure to untrusted
networks.

## Implemented Security Controls

### API Input Validation

ATLAS uses FastAPI and Pydantic to validate incoming API requests.

Implemented validation controls include:

- IPv4 and IPv6 address validation.
- Strict textual IP address input requirements.
- Rejection of implicit integer and boolean IP address conversions.
- Asset hostname length restrictions.
- CVE identifier length and format restrictions.
- ASCII-only decimal digits within CVE identifiers.
- Vulnerability description length restrictions.
- Enumerated asset criticality and vulnerability severity classifications.
- Rejection of unexpected request body fields.
- Shared URL path parameter validation.
- Query parameter classification validation.

These controls establish a consistent API input contract and reduce
the likelihood of malformed or unintended data entering persistent
storage.

### Database Security and Integrity

ATLAS uses SQLAlchemy for database access and SQLite for persistent
storage.

Database integrity controls include:

- Parameterized database operations through SQLAlchemy.
- Primary key constraints for asset and vulnerability identifiers.
- Foreign key enforcement on application database connections.
- Composite primary key constraints for asset-vulnerability associations.
- Duplicate record and association detection.
- Transaction rollback following SQLAlchemy commit failures.
- Isolated temporary databases for automated database testing.
- Automatic database initialization during application startup.
- Preservation of existing records during database initialization.
- Database engine disposal during application shutdown.

Database initialization creates missing tables without intentionally
deleting or overwriting existing records.

Database structural integrity and foreign key consistency were
verified during the v1.0 release preparation process.

Automatic database initialization is not a substitute for a
database schema migration system or a database backup strategy.

### Demonstration Data Security and Integrity

ATLAS includes an optional synthetic demonstration dataset intended
to showcase application functionality without requiring confidential
organizational information.

Demonstration data controls include:

- Validation of asset and vulnerability records before insertion.
- Detection of duplicate demonstration identifiers.
- Detection of duplicate association definitions.
- Validation of asset-vulnerability association references.
- Explicit identification of synthetic vulnerability descriptions.
- Detection of conflicting existing database records.
- Preservation of existing matching records.
- Preservation of unrelated database records.
- Atomic demonstration data insertion.
- Transaction rollback following demonstration insertion failures.
- Idempotent demonstration data initialization.
- Interactive confirmation before demonstration seeding by default.
- Display of the target database location before seeding.

Demonstration data insertion is performed within a single database
transaction. Database schema initialization occurs separately from
the demonstration data transaction.

The demonstration script does not intentionally delete or overwrite
existing records.

Existing records matching the demonstration dataset may be reused.
Matching record values do not establish the original provenance
of those records.

Demonstration data is not automatically inserted during API startup.

An isolated demonstration database is recommended when existing
development records should remain separate from synthetic data.

Demonstration CVE-formatted identifiers and descriptions are
illustrative and are not verified vulnerability intelligence.

### Cross-Origin Resource Sharing

The API implements a restricted Cross-Origin Resource Sharing
(CORS) configuration.

Approved development origins:

- `http://localhost:5173`
- `http://127.0.0.1:5173`

Approved application HTTP methods:

- GET
- POST
- PATCH
- DELETE

The application permits the Content-Type request header and does
not enable cross-origin credentials.

CORS is a browser-enforced security mechanism. It is not a
substitute for authentication, authorization, or network access
controls.

### Network Exposure

ATLAS is intended to operate using local loopback interfaces.

The recommended backend binding address is `127.0.0.1`.

The frontend uses the default local Vite development server
configuration.

The application should not be bound to publicly accessible
interfaces or exposed to untrusted networks without additional
security controls.

Interactive API documentation is enabled for local development,
testing, and technical demonstration.

### Dependency Security

Third-party dependencies were assessed during release preparation
using:

- `pip-audit` for Python dependencies.
- `npm audit` for JavaScript dependencies.

Identified JavaScript dependency vulnerabilities were remediated,
and subsequent audits reported no known dependency vulnerabilities
among the dependencies successfully assessed.

Committed dependency lockfiles support reproducible dependency
installation.

Dependency audit results represent a point-in-time assessment and
do not guarantee that dependencies are free from undiscovered
vulnerabilities.

### Repository Security

Repository security practices include:

- Exclusion of local environment configuration files.
- Exclusion of virtual environments and installed dependencies.
- Exclusion of SQLite databases and associated temporary files.
- Exclusion of generated build artifacts and development caches.
- Secret detection using Gitleaks.
- Review of tracked files and Git history for potentially
  sensitive information.

No secrets were detected in the scanned Git history during
release preparation.

Directory scanning produced findings within installed third-party
dependencies that appeared consistent with likely false positives.
These findings were not individually verified, and the affected
installed dependencies are excluded from version control.

Secret detection results are limited to the scanned content and
configured detection rules.

Frontend environment variables prefixed with `VITE_` are
considered publicly accessible configuration values and must
not contain secrets.

Application screenshots and demonstration documentation should
not contain confidential infrastructure information, credentials,
or other sensitive personal or organizational information.

### Information Disclosure

The API health endpoint returns a minimal application
availability response.

The health endpoint is not a comprehensive database readiness
or operational monitoring check.

Database SQL statement echo logging is disabled in the default
application configuration.

These measures reduce unnecessary information disclosure but
do not constitute comprehensive production error handling
or security logging.

## Security Regression Testing

ATLAS includes 313 automated backend tests at the v1.0 release
preparation milestone, including 48 dedicated security regression
tests.

Dedicated security coverage includes:

| Security test category                  | Test cases |
| --------------------------------------- | ---------: |
| CORS and health endpoint behavior       |          8 |
| Asset request body validation           |          4 |
| Vulnerability request body validation   |          7 |
| Asset path parameter validation         |          7 |
| Vulnerability path parameter validation |         10 |
| Query parameter validation              |          2 |
| IP address input validation             |         10 |
| **Total**                               |     **48** |

Additional automated tests cover:

- Asset and vulnerability domain validation.
- Database relationships and persistence.
- Repository operations.
- Transaction rollback.
- API functionality and error responses.
- Risk assessment behavior.
- Automatic database initialization.
- Preservation of existing database records.
- Application startup and shutdown behavior.
- Demonstration dataset validation.
- Demonstration record collision detection.
- Demonstration data transaction rollback.
- Idempotent demonstration data initialization.

Static analysis and code quality checks are performed using
Ruff and mypy.

Frontend quality verification includes ESLint, Prettier,
production build validation, and manual integration testing.

Automated testing improves confidence in application behavior
but does not establish that the application is free from
security vulnerabilities.

The documented test count represents automated test cases
rather than a measured code coverage percentage.

## Known Security Limitations

ATLAS v1.0 does not currently implement:

- User authentication.
- Role-based access control or authorization.
- Multi-user isolation.
- HTTPS or TLS termination.
- API rate limiting.
- Comprehensive request body size restrictions.
- Centralized security audit logging.
- Production-grade exception handling.
- Database encryption at rest.
- Comprehensive concurrent mutation handling.
- Automated dependency vulnerability monitoring.
- Automated database schema migrations.
- Automated database backup and recovery.
- External penetration testing.

Additional application limitations include:

- Asset hostname validation does not enforce complete DNS
  hostname syntax or guarantee that every accepted hostname
  can be addressed through a URL path.
- CVE identifier validation verifies structural format but does
  not verify the existence of a corresponding published CVE.
- Risk assessments use an application-defined scoring model
  rather than a complete industry-standard risk assessment
  framework.
- Assets without associated vulnerabilities are unassessed and
  should not be interpreted as secure.
- Inventory and risk reporting endpoints are designed for
  relatively small local datasets.
- Demonstration seeding is intended for trusted local operation
  rather than concurrent multi-user execution.
- Database initialization creates missing tables but does not
  migrate existing database schemas.

These limitations define the security and operational boundaries
of the v1.0 release.

## Safe Usage Guidelines

When operating ATLAS:

- Use trusted local development environments.
- Bind application services to loopback interfaces.
- Avoid storing confidential organizational asset information.
- Use synthetic or sanitized demonstration data.
- Use isolated demonstration databases when appropriate.
- Verify the target database location before seeding.
- Review existing records before using non-interactive seeding.
- Maintain appropriate backups of important database records.
- Keep application dependencies updated.
- Do not commit credentials, secrets, or local database files.
- Do not place secrets in frontend environment variables.
- Review screenshots and documentation before publication.
- Review security controls before considering any external
  deployment.

Installation, demonstration database configuration, and application
usage instructions are available in [README.md](README.md).

## Reporting Security Issues

Security issues should be reported privately whenever possible.

If private vulnerability reporting is enabled for the ATLAS
GitHub repository, use the repository's Security tab to
submit a report.

Avoid publishing sensitive vulnerability details, credentials,
or exploit demonstrations in public issues.

## Security Disclaimer

ATLAS is an educational and portfolio-oriented cybersecurity
application.

It is provided without any guarantee of security, reliability,
or suitability for production environments.

The implemented security controls, automated tests, and audit
results reflect the defined application scope and do not
replace a comprehensive independent security assessment.
