# 📯 GJALLARHORN — M365 DFIR Log Extraction Tool

> *"The horn that sounds across all worlds"*

**Mjolnir Security Inc.** — Digital Forensics & Incident Response

---

## Overview

GJALLARHORN is a comprehensive Microsoft 365 / Entra ID log extraction tool designed for DFIR investigations. It authenticates via the Microsoft Graph API using MSAL and systematically extracts all forensically relevant logs, saving them as structured JSON with SHA256 integrity hashes and a full extraction manifest.

## Log Sources Extracted

| # | Log Source | API Endpoint | License Required |
|---|-----------|-------------|-----------------|
| 01 | Organization Info | `/v1.0/organization` | Any |
| 02 | Domain Configuration | `/v1.0/domains` | Any |
| 03 | Interactive Sign-In Logs | `/v1.0/auditLogs/signIns` | Entra ID P1+ |
| 04 | Non-Interactive Sign-In Logs | `/beta/auditLogs/signIns` (nonInteractiveUser) | Entra ID P1+ |
| 05 | Service Principal Sign-In Logs | `/beta/auditLogs/signIns` (servicePrincipal) | Entra ID P1+ |
| 06 | Managed Identity Sign-In Logs | `/beta/auditLogs/signIns` (managedIdentity) | Entra ID P1+ |
| 07 | Directory Audit Logs | `/v1.0/auditLogs/directoryAudits` | Entra ID P1+ |
| 08 | Unified Audit Log (Purview) | `/beta/security/auditLog/queries` | E3 (180d) / E5 (365d) |
| 09 | Risk Detections | `/v1.0/identityProtection/riskDetections` | Entra ID P2 |
| 10 | Risky Users | `/v1.0/identityProtection/riskyUsers` | Entra ID P2 |
| 11 | Risky Service Principals | `/v1.0/identityProtection/riskyServicePrincipals` | Workload ID Premium |
| 12 | SP Risk Detections | `/v1.0/identityProtection/servicePrincipalRiskDetections` | Workload ID Premium |
| 13 | Conditional Access Policies | `/v1.0/identity/conditionalAccess/policies` | Entra ID P1+ |
| 14 | Named Locations | `/v1.0/identity/conditionalAccess/namedLocations` | Entra ID P1+ |
| 15 | Service Principals | `/v1.0/servicePrincipals` | Any |
| 16 | App Registrations | `/v1.0/applications` | Any |
| 17 | OAuth2 Permission Grants | `/v1.0/oauth2PermissionGrants` | Any |
| 18 | App Role Assignments | `/v1.0/servicePrincipals/{id}/appRoleAssignedTo` | Any |
| 19 | Directory Roles + Members | `/v1.0/directoryRoles` | Any |
| 20 | Active Role Assignments | `/v1.0/roleManagement/directory/roleAssignments` | Any |
| 21 | PIM Eligible Assignments | `/beta/roleManagement/directory/roleEligibilityScheduleInstances` | Entra ID P2 |
| 22 | User Directory | `/beta/users` (with signInActivity) | Entra ID P1+ |
| 23 | Target User Investigation | Per-user inbox rules, mailbox settings, auth methods, sign-ins | Varies |
| 24 | Security Alerts | `/v1.0/security/alerts_v2` | Defender for M365 |
| 25 | Security Incidents | `/v1.0/security/incidents` | Defender for M365 |
| 26 | Admin Consent Requests | `/v1.0/identityGovernance/appConsent/appConsentRequests` | Any |
| 27 | Cross-Tenant Access Policy | `/v1.0/policies/crossTenantAccessPolicy` | Any |
| 28 | Cross-Tenant Partners | `/v1.0/policies/crossTenantAccessPolicy/partners` | Any |
| 29 | Auth Methods Policy | `/v1.0/policies/authenticationMethodsPolicy` | Any |
| 30 | Security Groups | `/v1.0/groups` (securityEnabled) | Any |

## Prerequisites

- **Python 3.8+**
- **Entra ID App Registration** with required API permissions (see Setup)
- **Licensing** (determines which log sources are available):
  - Entra ID P1: Sign-in logs, audit logs, CA policies
  - Entra ID P2: Risk detections, risky users, PIM
  - Microsoft 365 E3: Unified Audit Log (180-day retention)
  - Microsoft 365 E5: Unified Audit Log (365-day retention), Defender alerts
- **Global Admin** (or equivalent) for granting admin consent to the app

## Installation

```bash
git clone <repo>
cd gjallarhorn
pip install -r requirements.txt
```

## Setup — Entra ID App Registration

### Option A: Automated Setup (PowerShell)

Run the setup helper to generate the required PowerShell commands:

```bash
python3 setup_app_registration.py
```

Then execute the generated commands in Azure Cloud Shell or local PowerShell.

### Option B: Manual Setup (Azure Portal)

1. **Register the App**
   - Go to **Entra ID → App registrations → New registration**
   - Name: `GJALLARHORN-DFIR`
   - Supported account types: **Single tenant**
   - Redirect URI: Leave blank (add later if using device code)

2. **Enable Public Client Flow** (for device code auth)
   - Go to **Authentication → Advanced settings**
   - Set **Allow public client flows** to **Yes**

3. **Add API Permissions**
   - Go to **API permissions → Add a permission → Microsoft Graph**
   - Add ALL permissions listed in `setup_app_registration.py`
   - Click **Grant admin consent for [Tenant]**

4. **Create Client Secret** (optional, for app-only auth)
   - Go to **Certificates & secrets → New client secret**
   - Copy the secret value immediately

5. **Copy Values to config.py**
   ```python
   TENANT_ID = "your-tenant-id"
   CLIENT_ID = "your-client-id"
   CLIENT_SECRET = "your-secret"  # Only for client_credentials
   AUTH_MODE = "device_code"       # or "client_credentials" or "ropc"
   USERNAME = "admin@contoso.com"  # Only for ropc
   ```

## Authentication Modes

### Device Code Flow (Recommended for DFIR)
- Interactive authentication via browser
- Uses delegated permissions (runs as the authenticated user)
- Best for: One-off investigations, ad-hoc extraction
- The user must have appropriate admin roles (Global Admin, Security Admin, etc.)

### Client Credentials Flow (App-Only)
- Non-interactive, uses application permissions
- Best for: Automated/scheduled extraction, CI/CD pipelines
- Requires a client secret or certificate

### ROPC Flow (Username + Password)
- Non-interactive, uses delegated permissions with a username and password
- Best for: Global Admin accounts **without MFA** in scripted/automated scenarios
- The app must have "Allow public client flows" enabled
- Password is sourced from `GJALLARHORN_PASSWORD` env var, or prompted interactively
- **Does NOT work with MFA-enforced accounts** — use device code flow instead

```bash
# ROPC example
export GJALLARHORN_PASSWORD='your-password'
python3 gjallarhorn.py --auth ropc --username admin@contoso.com
```

## Environment Variables

Secrets can be passed via environment variables to avoid exposing them in process listings:

| Variable | Purpose |
|----------|---------|
| `GJALLARHORN_CLIENT_SECRET` | Client secret (used instead of `--client-secret` CLI arg) |
| `GJALLARHORN_PASSWORD` | Password for ROPC auth (avoids interactive prompt) |

```bash
export GJALLARHORN_CLIENT_SECRET='your-client-secret'
export GJALLARHORN_PASSWORD='your-password'
python3 gjallarhorn.py --auth ropc --username admin@contoso.com
```

## Usage

### Basic Extraction (Last 30 Days)
```bash
python3 gjallarhorn.py --tenant-id <TENANT> --client-id <CLIENT>
```

### Specific Date Range
```bash
python3 gjallarhorn.py --start 2025-01-01 --end 2025-01-31
```

### With Target User Investigation
```bash
python3 gjallarhorn.py --users compromised@contoso.com admin@contoso.com
```

### Case-Specific Output
```bash
python3 gjallarhorn.py --case-id CASE-2025-042 --output /cases/CASE-2025-042/m365
```

### Client Credentials Auth
```bash
# Recommended: pass secret via env var
export GJALLARHORN_CLIENT_SECRET='your-secret'
python3 gjallarhorn.py --auth client_credentials

# Or via CLI (visible in process listings)
python3 gjallarhorn.py --auth client_credentials --client-secret "your-secret"
```

### ROPC Auth (Global Admin, no MFA)
```bash
export GJALLARHORN_PASSWORD='your-password'
python3 gjallarhorn.py --auth ropc --username admin@contoso.com
```

### Selective Extraction
```bash
# Only sign-in and audit logs
python3 gjallarhorn.py --only signin audit

# Everything except UAL (which can be slow)
python3 gjallarhorn.py --skip ual

# Available modules: org, signin, audit, ual, risk, policies,
#                    apps, roles, users, mailbox, security, groups, governance
```

## Output Structure

```
GJALLARHORN_CASE-2025-042_20250221_143022/
├── 00_EXTRACTION_MANIFEST.json          # Manifest with SHA256 hashes
├── 01_organization_info.json            # Tenant details
├── 02_domains.json                      # Domain configuration
├── 03_signin_logs_interactive.json      # Interactive sign-ins
├── 04_signin_logs_non_interactive.json  # Background/silent sign-ins
├── 05_signin_logs_service_principal.json # App/SP sign-ins
├── 06_signin_logs_managed_identity.json # Managed Identity auth events
├── 07_directory_audit_logs.json         # Entra ID audit trail
├── 08_unified_audit_log.json            # M365 Unified Audit Log
├── 09_risk_detections.json              # Identity Protection detections
├── 10_risky_users.json                  # Flagged risky users
├── 11_risky_service_principals.json     # Flagged risky SPs
├── 12_sp_risk_detections.json           # SP-specific risk events
├── 13_conditional_access_policies.json  # CA policy configuration
├── 14_named_locations.json              # Trusted/named locations
├── 15_service_principals.json           # Enterprise applications
├── 16_app_registrations.json            # Registered applications
├── 17_oauth2_permission_grants.json     # Consent grants (critical!)
├── 18_app_role_assignments.json         # App role assignments
├── 19_directory_roles.json              # Admin roles + members
├── 20_role_assignments_active.json      # Active role assignments
├── 21_role_assignments_eligible_pim.json # PIM eligible assignments
├── 22_users.json                        # Full user directory
├── 23_target_user_investigations.json   # Deep-dive on target users
├── 24_security_alerts.json              # Defender alerts
├── 25_security_incidents.json           # Security incidents
├── 26_admin_consent_requests.json       # Pending consent requests
├── 27_cross_tenant_access_policy.json   # B2B access config
├── 28_cross_tenant_partners.json        # B2B partner orgs
├── 29_auth_methods_policy.json          # MFA/auth policy
├── 30_security_groups.json              # Security groups
└── gjallarhorn.log                      # Extraction log
```

## Extraction Manifest

Every extraction generates `00_EXTRACTION_MANIFEST.json` containing:

- Tool version and extraction timestamp
- Date range and tenant ID
- Per-file record counts, file sizes, and SHA256 hashes
- Total API requests made and throttle events
- Extraction duration

This provides **chain of custody** documentation for the extracted evidence.

## DFIR Investigation Workflow

### 1. Initial Triage
```bash
# Quick extraction of sign-in and audit logs only
python3 gjallarhorn.py --only signin audit --days 7
```

### 2. BEC Investigation
```bash
# Full extraction with target user deep-dive
python3 gjallarhorn.py --days 30 \
    --users victim@contoso.com \
    --case-id BEC-2025-001
```

Key artifacts to examine:
- `17_oauth2_permission_grants.json` — Look for illicit consent grants
- `23_target_user_investigations.json` — Inbox rules with forwarding
- `03_signin_logs_interactive.json` — Suspicious IPs/locations
- `07_directory_audit_logs.json` — MFA method changes

### 3. Full Tenant Compromise
```bash
# Everything, extended lookback
python3 gjallarhorn.py --days 90 --case-id APT-2025-003
```

Key artifacts to examine:
- `09_risk_detections.json` — Identity Protection alerts
- `19_directory_roles.json` — Privilege escalation
- `15_service_principals.json` — Rogue applications
- `20_role_assignments_active.json` — New admin assignments
- `08_unified_audit_log.json` — Complete activity timeline

## Rate Limiting & Performance

- The tool implements automatic retry with exponential backoff for HTTP 429 (throttled) responses
- Default delay of 250ms between requests to stay within Graph API limits
- Pagination is handled automatically for all endpoints
- Large tenants may take 15-30+ minutes for full extraction
- The Unified Audit Log search is asynchronous and may take several minutes to complete

## Troubleshooting

| Error | Cause | Fix |
|-------|-------|-----|
| `403 Forbidden` | Missing API permissions | Re-run setup, grant admin consent |
| `401 Unauthorized` | Expired token or bad credentials | Re-authenticate |
| `Neither tenant is B2C or tenant doesn't have premium license` | Missing Entra ID P1/P2 | Sign-in logs require P1+ license |
| `AuditLogsQuery.Read.All` errors | Missing Purview license | UAL requires E3/E5 |
| Timeouts on UAL search | Large tenant, broad date range | Narrow date range or use `--skip ual` |

## Integration with YGGDRASIL

GJALLARHORN output is designed to be ingested by YGGDRASIL for case management and correlation with other Mjolnir tools. The JSON format and manifest structure are compatible with the YGGDRASIL evidence import pipeline.

## License & Data Retention Notes

| Log Source | Retention | License |
|-----------|-----------|---------|
| Entra Sign-In Logs | 30 days | P1/P2 |
| Entra Audit Logs | 30 days | P1/P2 |
| Unified Audit Log | 180 days (E3) / 365 days (E5) | E3/E5 |
| Risk Detections | Governed by Entra data retention | P2 |
| Security Alerts | Varies by Defender plan | Defender for M365 |

> **DFIR Tip:** For tenants without extended retention, extract logs as soon as possible after an incident is identified. Log data older than the retention window is permanently lost.

---

**GJALLARHORN** — Part of the Mjolnir Security Ecosystem 📯
