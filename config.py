"""
GJALLARHORN - M365 DFIR Log Extraction Tool
Configuration Module

Mjolnir Security Inc. - Digital Forensics & Incident Response
"""

# ──────────────────────────────────────────────────────────────
# Microsoft Entra ID App Registration Settings
# ──────────────────────────────────────────────────────────────
# Option 1: Use device code flow (interactive, recommended for DFIR)
#   - Register an app in Entra ID with the permissions below
#   - Enable "Allow public client flows" under Authentication
#   - Set AUTH_MODE = "device_code"
#
# Option 2: Use client credentials (app-only, for automation)
#   - Register an app in Entra ID with the permissions below
#   - Create a client secret
#   - Set AUTH_MODE = "client_credentials"
#
# Option 3: Use ROPC flow (username + password, for Global Admin)
#   - Register an app in Entra ID with the permissions below
#   - Enable "Allow public client flows" under Authentication
#   - Set AUTH_MODE = "ropc" and USERNAME to the Global Admin UPN
#   - MFA must NOT be enforced on the account (ROPC does not support MFA)
# ──────────────────────────────────────────────────────────────

AUTH_MODE = "device_code"  # "device_code", "client_credentials", or "ropc"

# App Registration Details
TENANT_ID = ""       # Your Azure AD Tenant ID
CLIENT_ID = ""       # Application (client) ID
CLIENT_SECRET = ""   # Only needed for client_credentials flow
USERNAME = ""        # Only needed for ROPC flow (Global Admin UPN)

# Custom User-Agent sent on ALL outbound HTTP requests
USER_AGENT = "MjolnirDFIR_Bot"

# ──────────────────────────────────────────────────────────────
# Required API Permissions (Application)
# ──────────────────────────────────────────────────────────────
# AuditLog.Read.All                - Sign-in & audit logs
# Directory.Read.All               - Users, groups, roles, apps
# IdentityRiskEvent.Read.All       - Risk detections
# IdentityRiskyUser.Read.All       - Risky users
# IdentityRiskyServicePrincipal.Read.All - Risky service principals
# Policy.Read.All                  - Conditional Access policies
# Mail.Read                        - Inbox rules (delegated only)
# MailboxSettings.Read             - Mailbox forwarding settings
# SecurityEvents.Read.All          - Security alerts
# AuditLogsQuery.Read.All          - Unified Audit Log (Purview)
# Reports.Read.All                 - Usage reports
# Organization.Read.All            - Tenant/org info
# Domain.Read.All                  - Domain info
# RoleManagement.Read.Directory    - Role assignments
# Application.Read.All             - App registrations
#
# For delegated (device_code) flow, grant these as Delegated permissions
# For client_credentials flow, grant these as Application permissions
# Admin consent is required for all permissions
# ──────────────────────────────────────────────────────────────

# Scopes for device code flow (delegated)
DELEGATED_SCOPES = [
    "https://graph.microsoft.com/AuditLog.Read.All",
    "https://graph.microsoft.com/Directory.Read.All",
    "https://graph.microsoft.com/IdentityRiskEvent.Read.All",
    "https://graph.microsoft.com/IdentityRiskyUser.Read.All",
    "https://graph.microsoft.com/IdentityRiskyServicePrincipal.Read.All",
    "https://graph.microsoft.com/Policy.Read.All",
    "https://graph.microsoft.com/Mail.Read",
    "https://graph.microsoft.com/MailboxSettings.Read",
    "https://graph.microsoft.com/SecurityEvents.Read.All",
    "https://graph.microsoft.com/SecurityAlert.Read.All",
    "https://graph.microsoft.com/SecurityIncident.Read.All",
    "https://graph.microsoft.com/AuditLogsQuery.Read.All",
    "https://graph.microsoft.com/Reports.Read.All",
    "https://graph.microsoft.com/Organization.Read.All",
    "https://graph.microsoft.com/Domain.Read.All",
    "https://graph.microsoft.com/RoleManagement.Read.Directory",
    "https://graph.microsoft.com/Application.Read.All",
    "https://graph.microsoft.com/User.Read.All",
    "https://graph.microsoft.com/Group.Read.All",
    "https://graph.microsoft.com/CrossTenantInformation.ReadBasic.All",
]

# Scopes for client credentials flow (application)
APPLICATION_SCOPES = ["https://graph.microsoft.com/.default"]

# Microsoft Graph API base URL
GRAPH_BASE_URL = "https://graph.microsoft.com"
GRAPH_V1 = f"{GRAPH_BASE_URL}/v1.0"
GRAPH_BETA = f"{GRAPH_BASE_URL}/beta"

# ──────────────────────────────────────────────────────────────
# Extraction Settings
# ──────────────────────────────────────────────────────────────
# How many days back to pull logs (default 30, max varies by license)
# Entra ID P1: Sign-in logs retained 30 days
# Entra ID P2: Sign-in logs retained 30 days (can export to Log Analytics for longer)
# Audit logs: retained 30 days (P1/P2)
# Unified Audit Log: 180 days (E3) / 365 days (E5)
DEFAULT_LOOKBACK_DAYS = 30

# Page size for Graph API requests (max 999 for most endpoints)
PAGE_SIZE = 999

# Request timeout in seconds
REQUEST_TIMEOUT = 120

# Rate limiting - delay between requests in seconds
REQUEST_DELAY = 0.25

# Max retries on throttling (429) responses
MAX_RETRIES = 5

# Retry backoff base (seconds) - exponential: base * 2^retry
RETRY_BACKOFF_BASE = 2

# ──────────────────────────────────────────────────────────────
# Unified Audit Log Settings
# ──────────────────────────────────────────────────────────────
# Record types to extract from UAL (empty = all records)
# Common DFIR-relevant record types:
UAL_RECORD_TYPES = []  # Empty = all. Examples: ["ExchangeAdmin", "AzureActiveDirectory", "SharePoint"]

# Specific operations to filter (empty = all operations)
UAL_OPERATIONS = []  # Empty = all. Examples: ["UserLoggedIn", "FileAccessed", "Add member to role."]

# ──────────────────────────────────────────────────────────────
# Target Users for Deep-Dive (Inbox Rules, Mailbox Config)
# ──────────────────────────────────────────────────────────────
# Provide UPNs of compromised/target users for detailed mailbox investigation
# Leave empty to skip mailbox-level extraction
TARGET_USERS = []  # e.g., ["user@contoso.com", "admin@contoso.com"]
