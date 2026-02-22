#!/usr/bin/env python3
"""
GJALLARHORN - Entra ID App Registration Setup Helper

This script outputs the PowerShell / Azure CLI commands needed to:
1. Register the app in Entra ID
2. Assign the required Graph API permissions
3. Grant admin consent

Run this to generate the commands, then execute them in your environment.
"""

import json

TOOL_NAME = "GJALLARHORN-DFIR"

# All required Graph API permissions with their IDs
# Reference: https://graphpermissions.merill.net/
PERMISSIONS = {
    # ─── Application Permissions (client_credentials flow) ───
    "application": {
        "AuditLog.Read.All": "b0afded3-3588-46d8-8b3d-9842eff778da",
        "Directory.Read.All": "7ab1d382-f21e-4acd-a863-ba3e13f7da61",
        "IdentityRiskEvent.Read.All": "6e472fd1-ad78-48da-a0f0-97ab2c6b769e",
        "IdentityRiskyUser.Read.All": "dc5007c0-2d7d-4c42-879c-2dab87571379",
        "IdentityRiskyServicePrincipal.Read.All": "607c7344-0eed-41e5-823a-9695b65a5e7c",
        "Policy.Read.All": "246dd0d5-5bd0-4def-940b-0421030a5b68",
        "Mail.Read": "810c84a8-4a9e-49e6-bf7d-12d183f40d01",
        "MailboxSettings.Read": "40f97065-369a-49f4-947c-6a90f8a4f8f9",
        "SecurityEvents.Read.All": "bf394140-e372-4bf9-a898-299cfc7564e5",
        "Reports.Read.All": "230c1aed-a721-4c5d-9cb4-a90514e508ef",
        "Organization.Read.All": "498476ce-e0fe-48b0-b801-37ba7e2685c6",
        "Domain.Read.All": "dbb9058a-0e50-45d7-ae91-66909b5d4664",
        "RoleManagement.Read.Directory": "483bed4a-2ad3-4361-a73b-c83ccdbdc53c",
        "Application.Read.All": "9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30",
        "SecurityAlert.Read.All": "472e4a4d-bb4a-4026-98d1-0b0d74cb74a5",
        "SecurityIncident.Read.All": "45cc0394-e837-488b-a098-1918f48d186c",
        "AuditLogsQuery.Read.All": "5765004c-0136-4006-9aa1-025e4e085fda",
        "User.Read.All": "df021288-bdef-4463-88db-98f22de89214",
        "Group.Read.All": "5b567255-7703-4780-807c-7be8301ae99b",
        "CrossTenantInformation.ReadBasic.All": "cac88765-0571-4b1b-bede-ea2dd8b11dc2",
    },
    # ─── Delegated Permissions (device_code flow) ───
    "delegated": {
        "AuditLog.Read.All": "e4c9e354-4dc5-45b8-9e7c-e1393b0b1a20",
        "Directory.Read.All": "06da0dbc-49e2-44d2-8312-53f166ab848a",
        "IdentityRiskEvent.Read.All": "8f6a01e7-0391-4ee5-aa22-a3af122cef27",
        "IdentityRiskyUser.Read.All": "d04bb851-cb7c-4146-97c7-ca3e71baf56c",
        "IdentityRiskyServicePrincipal.Read.All": "ea5c4ab0-5a73-4f35-8272-5d5c364f6c49",
        "Policy.Read.All": "572fea84-0151-49b2-9301-11cb16974376",
        "Mail.Read": "570282fd-fa5c-430d-a7fd-fc8dc98a9dca",
        "MailboxSettings.Read": "87f447af-9fa4-4c32-9dfa-4a57a73d18ce",
        "SecurityEvents.Read.All": "64733abd-851e-478a-bffb-e47a14b18235",
        "Reports.Read.All": "02e97553-ed7b-43d0-ab3c-f8bace0d040c",
        "Organization.Read.All": "4908d5b9-3e63-4f7a-a235-c3dfbb18e542",
        "Domain.Read.All": "b3f5e9c6-a3db-4d47-822b-5c893b4e8267",
        "RoleManagement.Read.Directory": "741c54c3-0c1e-44a1-818b-3f97ab4e8c67",
        "Application.Read.All": "c79f8652-7a06-4c1e-b5d1-27f3e11c9ede",
        "User.Read.All": "a154be20-db9c-4678-8ab7-66f6cc099a59",
        "Group.Read.All": "5f8c59db-677d-491f-a6b8-5f174b11ec1d",
    },
}


def generate_powershell_commands():
    """Generate PowerShell commands for app registration setup."""

    print("=" * 70)
    print("GJALLARHORN - Entra ID App Registration Setup")
    print("PowerShell Commands (run in Azure Cloud Shell or local PS)")
    print("=" * 70)
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 1: Install required modules (if not already)")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print("Install-Module Microsoft.Graph -Scope CurrentUser -Force")
    print("Import-Module Microsoft.Graph.Applications")
    print("Import-Module Microsoft.Graph.Identity.SignIns")
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 2: Connect to Microsoft Graph")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print("Connect-MgGraph -Scopes 'Application.ReadWrite.All','AppRoleAssignment.ReadWrite.All'")
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 3: Register the application")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print(f'$appName = "{TOOL_NAME}"')
    print()
    print("# Create the app registration")
    print('$app = New-MgApplication -DisplayName $appName -SignInAudience "AzureADMyOrg" `')
    print('    -PublicClient @{ RedirectUris = @("https://login.microsoftonline.com/common/oauth2/nativeclient") } `')
    print('    -IsFallbackPublicClient $true')
    print()
    print("# Display the app details")
    print('Write-Host "Application ID (Client ID): $($app.AppId)"')
    print('Write-Host "Object ID: $($app.Id)"')
    print('Write-Host "Tenant ID: $(Get-MgContext | Select-Object -ExpandProperty TenantId)"')
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 4: Add API Permissions")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print("# Microsoft Graph App ID (constant)")
    print('$graphAppId = "00000003-0000-0000-c000-000000000000"')
    print()
    print("# Build required resource access list")
    print("$requiredResourceAccess = @(")
    print("    @{")
    print('        ResourceAppId = $graphAppId')
    print('        ResourceAccess = @(')

    # Application permissions
    for perm_name, perm_id in PERMISSIONS["application"].items():
        print(f'            @{{ Id = "{perm_id}"; Type = "Role" }}   # {perm_name}')

    print("        )")
    print("    }")
    print(")")
    print()
    print("Update-MgApplication -ApplicationId $app.Id -RequiredResourceAccess $requiredResourceAccess")
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 5: Grant Admin Consent")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print("# Create service principal for the app")
    print("$sp = New-MgServicePrincipal -AppId $app.AppId")
    print()
    print("# Get the Microsoft Graph service principal")
    print('$graphSp = Get-MgServicePrincipal -Filter "appId eq \'$graphAppId\'"')
    print()
    print("# Grant admin consent for each permission")
    print("foreach ($access in $requiredResourceAccess[0].ResourceAccess) {")
    print("    New-MgServicePrincipalAppRoleAssignment `")
    print("        -ServicePrincipalId $sp.Id `")
    print("        -PrincipalId $sp.Id `")
    print("        -ResourceId $graphSp.Id `")
    print("        -AppRoleId $access.Id")
    print("}")
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 6: (Optional) Create Client Secret for app-only")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print("# Only needed if using client_credentials auth mode")
    print('$secret = Add-MgApplicationPassword -ApplicationId $app.Id `')
    print(f'    -PasswordCredential @{{ DisplayName = "{TOOL_NAME}-Secret"; EndDateTime = (Get-Date).AddDays(90) }}')
    print()
    print('Write-Host "Client Secret: $($secret.SecretText)"')
    print('Write-Host "Secret Expiry: $($secret.EndDateTime)"')
    print('Write-Host ""')
    print('Write-Host "IMPORTANT: Save this secret now. It cannot be retrieved later."')
    print()
    print("# ═══════════════════════════════════════════════════════")
    print("# STEP 7: Output config values")
    print("# ═══════════════════════════════════════════════════════")
    print()
    print('Write-Host ""')
    print('Write-Host "═══════════════════════════════════════════════"')
    print('Write-Host "Copy these values to config.py:"')
    print('Write-Host "═══════════════════════════════════════════════"')
    print('Write-Host "TENANT_ID = \'$(Get-MgContext | Select-Object -ExpandProperty TenantId)\'"')
    print('Write-Host "CLIENT_ID = \'$($app.AppId)\'"')
    print('Write-Host "CLIENT_SECRET = \'$($secret.SecretText)\'"  # If using client_credentials')
    print('Write-Host "═══════════════════════════════════════════════"')
    print()


def generate_azure_cli_commands():
    """Generate Azure CLI commands as an alternative."""

    print()
    print("=" * 70)
    print("ALTERNATIVE: Azure CLI Commands")
    print("=" * 70)
    print()
    print("# Login")
    print("az login")
    print()
    print("# Create app registration")
    print(f'az ad app create --display-name "{TOOL_NAME}" \\')
    print('    --sign-in-audience AzureADMyOrg \\')
    print('    --enable-id-token-issuance false \\')
    print('    --is-fallback-public-client true')
    print()
    print("# Get the app ID")
    print(f'APP_ID=$(az ad app list --display-name "{TOOL_NAME}" --query "[0].appId" -o tsv)')
    print('echo "Client ID: $APP_ID"')
    print()
    print("# Create service principal")
    print('az ad sp create --id $APP_ID')
    print()
    print("# Add permissions and grant consent")
    print("# (Use the PowerShell method above for easier permission assignment)")
    print()


def generate_permissions_json():
    """Output permissions as JSON for reference."""
    output = {
        "tool": TOOL_NAME,
        "permissions": {
            "application_permissions": list(PERMISSIONS["application"].keys()),
            "delegated_permissions": list(PERMISSIONS["delegated"].keys()),
        },
        "notes": {
            "sign_in_logs": "Requires Entra ID P1 or P2 license",
            "risk_detections": "Requires Entra ID P2 license",
            "risky_users": "Requires Entra ID P2 license",
            "unified_audit_log": "Requires Purview Audit Standard (E3) or Premium (E5)",
            "security_alerts": "Requires Microsoft Defender for Microsoft 365",
        },
    }
    print()
    print("=" * 70)
    print("Permissions Reference (JSON)")
    print("=" * 70)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    generate_powershell_commands()
    generate_azure_cli_commands()
    generate_permissions_json()
