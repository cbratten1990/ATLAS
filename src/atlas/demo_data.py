"""
Synthetic demonstration dataset for the ATLAS cybersecurity platform.

Represent the infrastructure and security findings of a fictional
small enterprise for local demonstrations and portfolio presentations.

The dataset includes IPv4 and IPv6 assets, multiple criticality
and severity classifications, shared vulnerabilities, and assets
without associated security findings.

All vulnerability identifiers and descriptions are illustrative.
They do not represent verified CVE records or actual security findings.

This module defines demonstration data only. Importing this module
does not establish database connections or modify persistent records.
"""

from typing import Literal

# =============================================================================
# DEMONSTRATION DATA TYPE DEFINITIONS
# =============================================================================

# Define supported demonstration asset criticality classifications.
type DemoCriticality = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Define supported demonstration vulnerability severity classifications.
type DemoSeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Define asset records as hostname, IP address, and criticality.
type DemoAsset = tuple[str, str, DemoCriticality]

# Define vulnerability records as CVE identifier, description, and severity.
type DemoVulnerability = tuple[str, str, DemoSeverity]

# Define associations as asset hostname and vulnerability identifier.
type DemoAssociation = tuple[str, str]


# =============================================================================
# DEMONSTRATION ASSET INVENTORY
# =============================================================================

# Represent a fictional enterprise containing 15 infrastructure assets.
DEMO_ASSETS: tuple[DemoAsset, ...] = (
    # Critical server infrastructure.
    ("DC-01", "192.168.10.10", "CRITICAL"),
    ("DC-02", "192.168.10.11", "CRITICAL"),
    ("DB-PROD-01", "192.168.10.20", "CRITICAL"),
    ("BACKUP-01", "192.168.10.30", "CRITICAL"),
    # Production application infrastructure.
    ("WEB-PROD-01", "192.168.20.10", "HIGH"),
    ("WEB-PROD-02", "192.168.20.11", "HIGH"),
    ("APP-PROD-01", "192.168.20.20", "HIGH"),
    ("FILE-SERVER-01", "192.168.10.40", "HIGH"),
    # Network infrastructure.
    ("VPN-GATEWAY-01", "192.168.40.10", "HIGH"),
    ("CORE-SWITCH-01", "192.168.40.20", "HIGH"),
    # Employee workstations.
    ("WS-FINANCE-01", "192.168.30.101", "MEDIUM"),
    ("WS-HR-01", "192.168.30.102", "MEDIUM"),
    ("WS-IT-01", "192.168.30.103", "MEDIUM"),
    # Development and testing infrastructure.
    ("DEV-LINUX-01", "2001:db8:50::10", "LOW"),
    ("LAB-TEST-01", "192.168.50.20", "LOW"),
)


# =============================================================================
# DEMONSTRATION VULNERABILITY INVENTORY
# =============================================================================

# Define synthetic security findings across all severity classifications.
DEMO_VULNERABILITIES: tuple[DemoVulnerability, ...] = (
    # Critical-severity findings.
    (
        "CVE-2026-99999001",
        "Synthetic demo: Remote code execution weakness in a network-facing service.",
        "CRITICAL",
    ),
    (
        "CVE-2026-99999002",
        "Synthetic demo: Authentication bypass weakness in a "
        "privileged management interface.",
        "CRITICAL",
    ),
    (
        "CVE-2026-99999003",
        "Synthetic demo: Database service vulnerability allowing "
        "unauthorized access to sensitive information.",
        "CRITICAL",
    ),
    # High-severity findings.
    (
        "CVE-2026-99999004",
        "Synthetic demo: Local privilege escalation weakness in "
        "an operating system component.",
        "HIGH",
    ),
    (
        "CVE-2026-99999005",
        "Synthetic demo: Insufficient input validation in a "
        "production web application.",
        "HIGH",
    ),
    (
        "CVE-2026-99999006",
        "Synthetic demo: Unauthorized access weakness in a file-sharing service.",
        "HIGH",
    ),
    # Medium-severity findings.
    (
        "CVE-2026-99999007",
        "Synthetic demo: Information disclosure weakness in "
        "application error responses.",
        "MEDIUM",
    ),
    (
        "CVE-2026-99999008",
        "Synthetic demo: Weak cryptographic configuration in "
        "a network management service.",
        "MEDIUM",
    ),
    (
        "CVE-2026-99999009",
        "Synthetic demo: Improper session expiration in "
        "an application authentication component.",
        "MEDIUM",
    ),
    # Low-severity findings.
    (
        "CVE-2026-99999010",
        "Synthetic demo: Excessive service version information "
        "exposed through network responses.",
        "LOW",
    ),
    (
        "CVE-2026-99999011",
        "Synthetic demo: Missing recommended HTTP security headers "
        "in an application response.",
        "LOW",
    ),
    (
        "CVE-2026-99999012",
        "Synthetic demo: Unnecessary diagnostic information "
        "exposed by a development service.",
        "LOW",
    ),
)


# =============================================================================
# DEMONSTRATION ASSET-VULNERABILITY ASSOCIATIONS
# =============================================================================

# Associate synthetic findings with relevant infrastructure assets.
DEMO_ASSOCIATIONS: tuple[DemoAssociation, ...] = (
    # Domain controller findings.
    ("DC-01", "CVE-2026-99999001"),
    ("DC-01", "CVE-2026-99999004"),
    # Production database findings.
    ("DB-PROD-01", "CVE-2026-99999003"),
    ("DB-PROD-01", "CVE-2026-99999007"),
    # Backup infrastructure findings.
    ("BACKUP-01", "CVE-2026-99999008"),
    # Production web server findings.
    ("WEB-PROD-01", "CVE-2026-99999001"),
    ("WEB-PROD-01", "CVE-2026-99999005"),
    ("WEB-PROD-01", "CVE-2026-99999011"),
    ("WEB-PROD-02", "CVE-2026-99999005"),
    ("WEB-PROD-02", "CVE-2026-99999011"),
    # Production application server findings.
    ("APP-PROD-01", "CVE-2026-99999005"),
    ("APP-PROD-01", "CVE-2026-99999007"),
    ("APP-PROD-01", "CVE-2026-99999009"),
    # File server findings.
    ("FILE-SERVER-01", "CVE-2026-99999006"),
    ("FILE-SERVER-01", "CVE-2026-99999004"),
    # Network infrastructure findings.
    ("VPN-GATEWAY-01", "CVE-2026-99999002"),
    ("VPN-GATEWAY-01", "CVE-2026-99999008"),
    ("CORE-SWITCH-01", "CVE-2026-99999008"),
    ("CORE-SWITCH-01", "CVE-2026-99999010"),
    # Employee workstation findings.
    ("WS-FINANCE-01", "CVE-2026-99999004"),
    ("WS-FINANCE-01", "CVE-2026-99999009"),
    ("WS-HR-01", "CVE-2026-99999004"),
    # Development and testing findings.
    ("DEV-LINUX-01", "CVE-2026-99999004"),
    ("DEV-LINUX-01", "CVE-2026-99999012"),
    ("LAB-TEST-01", "CVE-2026-99999010"),
    # DC-02 and WS-IT-01 intentionally have no associated findings.
)
