# GJALLARHORN — M365 & Entra ID DFIR Log Extractor

> *"The horn that sounds across all worlds"*

**Mjolnir Security Inc.** — Digital Forensics & Incident Response

---

## What is GJALLARHORN?

GJALLARHORN is an open-source forensic log extraction tool for **Microsoft 365** and **Entra ID** (formerly Azure Active Directory) environments. It is purpose-built for Digital Forensics & Incident Response (DFIR) practitioners who need to rapidly collect, preserve, and document cloud audit evidence during an active investigation.

The tool authenticates to Microsoft Graph API using MSAL and systematically pulls all forensically relevant log sources in a single run — outputting structured JSON files alongside SHA256 integrity hashes and a chain-of-custody manifest.

---

## Why GJALLARHORN?

When responding to a Business Email Compromise (BEC), account takeover, or tenant-wide intrusion in M365, investigators routinely need to collect logs from a dozen or more separate Graph API endpoints — each with different filter syntax, pagination behavior, license requirements, and rate limits. Doing this manually is slow, error-prone, and risks missing volatile data before it falls outside the retention window.

GJALLARHORN solves this by:

- **Collecting all 30 log sources in a single command** — sign-in logs, audit logs, risk detections, app consents, role assignments, inbox rules, and more
- **Handling pagination and rate limiting automatically** — exponential backoff on 429s, transparent `@odata.nextLink` traversal
- **Generating a forensic manifest** — per-file SHA256 hashes, record counts, and timestamps for chain-of-custody documentation
- **Supporting three authentication modes** — device code (interactive), client credentials (app-only), and ROPC (scripted with a Global Admin)
- **Targeting specific users for deep-dive extraction** — inbox rules, mailbox forwarding, registered auth methods, and filtered sign-in history per user

---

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

> **Note:** Log sources that require a license you don't have will return a 403 or a license error. GJALLARHORN logs the error, skips the source, and continues with the rest of the extraction.

---

## Prerequisites

- **Python 3.8+**
- **Entra ID App Registration** with appropriate API permissions (see [Setup](#setup--entra-id-app-registration) below)
- **Admin role** in the target tenant — Global Admin or Security Admin is recommended to consent to all required permissions
- **Licensing** determines which log sources are accessible:

| License | Unlocks |
|---------|---------|
| Any M365 / Entra ID | Org info, domains, apps, roles, groups |
| Entra ID P1 | Sign-in logs, directory audit logs, CA policies |
| Entra ID P2 | Risk detections, risky users, PIM eligible assignments |
| Workload Identities Premium | Risky service principals, SP risk detections |
| Microsoft 365 E3 | Unified Audit Log (180-day retention) |
| Microsoft 365 E5 | Unified Audit Log (365-day retention), Defender alerts |

---

## Installation

```bash
git clone https://github.com/mjolnirsecurity/gjallarhorn-dfir.git
cd gjallarhorn-dfir
pip install -r requirements.txt
```

A virtual environment is recommended:

```bash
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

---

## Setup — Entra ID App Registration

GJALLARHORN requires an **Entra ID App Registration** with API permissions granted in the target tenant. You need to do this once per tenant.

### Option A: Automated Setup (PowerShell — Recommended)

Run the setup helper to generate all required PowerShell commands:

```bash
python3 setup_app_registration.py
```

This outputs ready-to-run PowerShell that registers the app, assigns all permissions, and grants admin consent. Execute the output in **Azure Cloud Shell** or a local PowerShell session with the Microsoft Graph module installed.

### Option B: Manual Setup (Azure Portal)

1. **Register the App**
   - Go to **Entra ID → App registrations → New registration**
   - Name: `GJALLARHORN-DFIR`
   - Supported account types: **Single tenant**
   - Redirect URI: Leave blank

2. **Enable Public Client Flow** (required for device code auth)
   - Go to **Authentication → Advanced settings**
   - Set **Allow public client flows** to **Yes**

3. **Add API Permissions**
   - Go to **API permissions → Add a permission → Microsoft Graph**
   - Add all permissions listed in `setup_app_registration.py` (see the `PERMISSIONS` dict)
   - Click **Grant admin consent for [your tenant]**

4. **Create Client Secret** (optional — only needed for app-only / automated auth)
   - Go to **Certificates & secrets → New client secret**
   - Copy the value immediately — it is only shown once

5. **Update config.py** with your app's values:
   ```python
   TENANT_ID = "your-tenant-id"
   CLIENT_ID = "your-client-id"
   CLIENT_SECRET = "your-secret"  # Only for client_credentials mode
   AUTH_MODE = "device_code"      # or "client_credentials" or "ropc"
   USERNAME = "admin@contoso.com" # Only for ropc mode
   ```

---

## Authentication Modes

### Device Code Flow (Recommended for DFIR)

Interactive authentication via browser. The tool prints a code and a URL; you open the URL, enter the code, and authenticate as yourself. Uses **delegated permissions** — the tool acts as the signed-in user.

Best for: on-site DFIR investigations, one-off extractions, situations where the responder has the necessary admin roles.

```bash
python3 gjallarhorn.py
```

### Client Credentials Flow (App-Only / Automated)

Non-interactive. Uses the app's own identity (client ID + secret or certificate) with **application permissions**. No user sign-in required.

Best for: automated/scheduled extractions, situations where interactive sign-in is not practical.

```bash
export GJALLARHORN_CLIENT_SECRET='your-client-secret'
python3 gjallarhorn.py --auth client_credentials
```

### ROPC Flow (Username + Password)

Non-interactive delegated auth. Authenticates as a named user account using a username and password.

Best for: Global Admin accounts **without MFA** in scripted scenarios.

> **Warning:** ROPC does not support accounts with MFA enforced. Use device code flow for MFA-protected accounts.

```bash
export GJALLARHORN_PASSWORD='your-password'
python3 gjallarhorn.py --auth ropc --username admin@contoso.com
```

---

## Environment Variables

Pass secrets via environment variables to avoid exposing them in process listings (`ps aux`):

| Variable | Purpose |
|----------|---------|
| `GJALLARHORN_CLIENT_SECRET` | Client secret for app-only auth |
| `GJALLARHORN_PASSWORD` | Password for ROPC auth |

---

## Usage

### Quick Start — Extract the Last 30 Days

```bash
python3 gjallarhorn.py --tenant-id <TENANT_ID> --client-id <CLIENT_ID>
```

If `TENANT_ID` and `CLIENT_ID` are already set in `config.py`, just run:

```bash
python3 gjallarhorn.py
```

### Command Reference

```
usage: gjallarhorn.py [-h] [--tenant-id TENANT_ID] [--client-id CLIENT_ID]
                      [--client-secret CLIENT_SECRET] [--auth {device_code,client_credentials,ropc}]
                      [--username USERNAME] [--start START] [--end END] [--days DAYS]
                      [--users USERS [USERS ...]] [--output OUTPUT] [--case-id CASE_ID]
                      [--skip {org,signin,audit,ual,risk,policies,apps,roles,users,mailbox,security,groups,governance} [...]]
                      [--only {org,signin,audit,ual,risk,policies,apps,roles,users,mailbox,security,groups,governance} [...]]
                      [--verbose]
```

### Examples

```bash
# Extract last 30 days (default)
python3 gjallarhorn.py

# Specific date range
python3 gjallarhorn.py --start 2025-01-01 --end 2025-01-31

# Last 7 days only
python3 gjallarhorn.py --days 7

# Deep-dive on specific users (inbox rules, forwarding, auth methods, sign-ins)
python3 gjallarhorn.py --users compromised@contoso.com admin@contoso.com

# Tag the output with a case number
python3 gjallarhorn.py --case-id CASE-2025-042 --output /cases/CASE-2025-042/m365

# Only extract sign-in and audit logs (fast triage)
python3 gjallarhorn.py --only signin audit

# Extract everything except UAL (which can be slow on large tenants)
python3 gjallarhorn.py --skip ual

# Client credentials auth (app-only)
export GJALLARHORN_CLIENT_SECRET='your-secret'
python3 gjallarhorn.py --auth client_credentials

# ROPC auth (Global Admin without MFA)
export GJALLARHORN_PASSWORD='your-password'
python3 gjallarhorn.py --auth ropc --username admin@contoso.com

# Verbose logging
python3 gjallarhorn.py --verbose
```

### Available Modules for `--skip` / `--only`

| Module | What it extracts |
|--------|-----------------|
| `org` | Organization info, domain configuration |
| `signin` | Interactive, non-interactive, SP, and managed identity sign-in logs |
| `audit` | Directory audit logs |
| `ual` | Unified Audit Log (Purview) |
| `risk` | Risk detections, risky users, risky SPs |
| `policies` | Conditional Access, named locations, cross-tenant access, auth methods policy |
| `apps` | Service principals, app registrations, OAuth2 grants, app role assignments |
| `roles` | Directory roles + members, active and PIM eligible assignments |
| `users` | Full user directory with sign-in activity |
| `mailbox` | Per-user inbox rules, mailbox settings, forwarding (requires `--users`) |
| `security` | Security alerts, security incidents |
| `groups` | Security groups |
| `governance` | Admin consent requests |

---

## Output Structure

Each extraction run creates a timestamped output directory:

```
GJALLARHORN_CASE-2025-042_20250221_143022/
├── 00_EXTRACTION_MANIFEST.json          # Chain-of-custody manifest with SHA256 hashes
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
├── 17_oauth2_permission_grants.json     # Consent grants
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
└── gjallarhorn.log                      # Full extraction log
```

---

## Extraction Manifest

Every run produces `00_EXTRACTION_MANIFEST.json` containing:

- Tool version and extraction timestamp
- Date range queried and tenant ID
- Authentication mode used
- Per-file: record count, file size, SHA256 hash, and extraction timestamp
- Total API requests made and throttle events encountered
- Total extraction duration

This provides **chain-of-custody documentation** suitable for evidentiary use.

Example manifest entry:

```json
{
  "03_signin_logs_interactive.json": {
    "category": "sign-in",
    "record_count": 14823,
    "file_size_bytes": 48291047,
    "sha256": "a3f9c2d1...",
    "extracted_at": "2025-02-21T14:32:11.483Z"
  }
}
```

---

## DFIR Investigation Workflows

### Initial Triage (Fast)

When you first get access to a tenant, pull just the sign-in and audit logs to orient yourself:

```bash
python3 gjallarhorn.py --only signin audit --days 7
```

Key files to review:
- `03_signin_logs_interactive.json` — Unusual IPs, countries, user agents
- `07_directory_audit_logs.json` — Recent changes to users, groups, roles, and apps

### Business Email Compromise (BEC) Investigation

```bash
python3 gjallarhorn.py --days 30 \
    --users victim@contoso.com \
    --case-id BEC-2025-001
```

Key artifacts:
- `17_oauth2_permission_grants.json` — Illicit OAuth consent grants (attacker-registered apps)
- `23_target_user_investigations.json` — Inbox rules forwarding to external addresses
- `03_signin_logs_interactive.json` — Sign-ins from attacker IPs/geolocation
- `07_directory_audit_logs.json` — MFA method additions, password changes

### Full Tenant Compromise

```bash
python3 gjallarhorn.py --days 90 --case-id APT-2025-003
```

Key artifacts:
- `09_risk_detections.json` — Identity Protection detections (impossible travel, leaked credentials, etc.)
- `19_directory_roles.json` — Who has Global Admin / privileged roles
- `20_role_assignments_active.json` — Recent role assignment changes
- `15_service_principals.json` — Rogue or recently created enterprise applications
- `08_unified_audit_log.json` — Complete cross-workload activity timeline
- `21_role_assignments_eligible_pim.json` — PIM-eligible assignments that may have been activated

### Investigating a Specific Compromised Account

```bash
python3 gjallarhorn.py --only signin mailbox \
    --users compromised@contoso.com \
    --days 30
```

This extracts all sign-in logs filtered to the target user and performs a full mailbox investigation (inbox rules, forwarding, mailbox settings, registered auth methods).

---

## Rate Limiting & Performance

- Automatic retry with exponential backoff on HTTP 429 (throttled) responses
- 250ms delay between requests (configurable in `config.py`) to stay within Graph API limits
- Pagination is handled automatically for all endpoints
- Large tenants may take 15–30+ minutes for a full extraction
- The Unified Audit Log search is asynchronous — GJALLARHORN polls until the search completes (up to 10 minutes) before retrieving results

To speed up extractions on large tenants, use `--skip ual` to skip the UAL (which is typically the slowest source) or use `--only` to extract only what you need.

---

## Troubleshooting

| Error | Cause | Fix |
|-------|-------|-----|
| `403 Forbidden` | Missing API permissions or admin consent not granted | Re-run setup, grant admin consent in Entra ID |
| `401 Unauthorized` | Expired or invalid token | Re-authenticate; check that the app is registered correctly |
| `Neither tenant is B2C or tenant doesn't have premium license` | Entra ID P1/P2 not licensed | These log sources require a P1+ license; use `--skip signin` if not available |
| `AuditLogsQuery.Read.All` errors | Missing Purview license or permission | UAL requires E3/E5; use `--skip ual` if not available |
| UAL search times out | Large tenant or broad date range | Narrow the date range or use `--skip ual` |
| `Mail.Read` 403 for target users | Delegated permission not consented or insufficient role | Ensure the authenticated user has mailbox access to the target accounts |
| Empty results for risk endpoints | No P2 license | Identity Protection features require Entra ID P2 |

---

## Log Retention Reference

| Log Source | Default Retention | License Required |
|-----------|-------------------|-----------------|
| Entra ID Sign-In Logs | 30 days | P1 / P2 |
| Entra ID Directory Audit Logs | 30 days | P1 / P2 |
| Unified Audit Log | 180 days (E3) / 365 days (E5) | E3 / E5 |
| Risk Detections | Governed by Entra data retention policy | P2 |
| Security Alerts | Varies by Defender plan | Defender for M365 |

> **DFIR Tip:** Extract logs as early as possible after an incident is identified. Entra ID sign-in and audit logs have a 30-day retention window by default — data older than that is permanently gone unless it was previously exported to a SIEM or Log Analytics Workspace.

---

## Security Considerations

- `config.py` contains placeholders only — never commit real credentials to source control
- Use environment variables (`GJALLARHORN_CLIENT_SECRET`, `GJALLARHORN_PASSWORD`) instead of CLI args to keep secrets out of process listings
- Scope the app registration to a single tenant (`AzureADMyOrg`) and limit its lifetime
- For one-time investigations, prefer device code flow (delegated) over app-only credentials
- Rotate or delete the client secret after the investigation is complete
- Treat extraction output as sensitive evidence — restrict access appropriately

---

## Legal Notice

GJALLARHORN is intended for use by authorized security personnel investigating incidents in environments where they have explicit written authorization. Extracting logs from a Microsoft 365 tenant without authorization may violate applicable laws, including the Computer Fraud and Abuse Act (CFAA), GDPR, and other regional data protection regulations.

**Do not use this tool against any tenant you are not explicitly authorized to investigate.**

---

## Contributing

Issues and pull requests are welcome. If you encounter a bug, a new API endpoint worth adding, or a missing DFIR use case, please open an issue on GitHub.

When contributing:
- Keep changes focused and well-described in the PR
- Test against a real tenant before submitting
- Do not include real credentials, tenant IDs, or PII in any submission

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

**GJALLARHORN** — Part of the Mjolnir Security open-source toolkit
