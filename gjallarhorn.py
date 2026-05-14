#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════╗
║                        GJALLARHORN                                ║
║             M365 DFIR Log Extraction Tool v1.0                    ║
║                                                                   ║
║  Mjolnir Security Inc. - Digital Forensics & Incident Response    ║
║  "The horn that sounds across all worlds"                         ║
╚═══════════════════════════════════════════════════════════════════╝

Extracts all forensically relevant logs from Microsoft 365 / Entra ID
using the Microsoft Graph API for DFIR investigations.

Log Sources:
  ► Entra ID Sign-In Logs (Interactive + Non-Interactive + SP + MI)
  ► Entra ID Directory Audit Logs
  ► Unified Audit Log (Purview Audit Search API)
  ► Identity Protection Risk Detections
  ► Risky Users & Risky Service Principals
  ► Conditional Access Policies
  ► OAuth2 Permission Grants (Consent Grants)
  ► Service Principals & App Registrations
  ► Directory Role Assignments
  ► Domain Configuration
  ► Organization Details
  ► User Listing (Full Directory)
  ► Per-User: Inbox Rules, Mailbox Settings, Mail Forwarding
  ► Security Alerts (Microsoft Defender)

Usage:
  1. Edit config.py with your Tenant ID, Client ID, etc.
  2. python3 gjallarhorn.py [options]

Author: Mjolnir Security Inc.
"""

import argparse
import getpass
import html as html_module
import json
import os
import re
import sys
import time
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

try:
    import msal
    import requests
    from dateutil import parser as dateutil_parser
except ImportError:
    print("[!] Missing dependencies. Install with:")
    print("    pip install msal requests python-dateutil rich")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

import config

# ──────────────────────────────────────────────────────────────────
# Globals & Helpers
# ──────────────────────────────────────────────────────────────────

def _sanitize_odata_string(value: str) -> str:
    """Escape single quotes in OData string literals to prevent injection."""
    return value.replace("'", "''")

# ──────────────────────────────────────────────────────────────────
# Logging
# ──────────────────────────────────────────────────────────────────
VERSION = "1.0.0"
TOOL_NAME = "GJALLARHORN"

if RICH_AVAILABLE:
    console = Console()
else:
    console = None

logger = logging.getLogger(TOOL_NAME)


def setup_logging(output_dir: Path, verbose: bool = False):
    """Configure logging to file and console."""
    log_file = output_dir / "gjallarhorn.log"
    level = logging.DEBUG if verbose else logging.INFO

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[
            logging.FileHandler(log_file, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )


def print_banner():
    """Display the tool banner."""
    banner = """
   ██████╗      ██╗ █████╗ ██╗     ██╗      █████╗ ██████╗ ██╗  ██╗ ██████╗ ██████╗ ███╗   ██╗
  ██╔════╝      ██║██╔══██╗██║     ██║     ██╔══██╗██╔══██╗██║  ██║██╔═══██╗██╔══██╗████╗  ██║
  ██║  ███╗     ██║███████║██║     ██║     ███████║██████╔╝███████║██║   ██║██████╔╝██╔██╗ ██║
  ██║   ██║██   ██║██╔══██║██║     ██║     ██╔══██║██╔══██╗██╔══██║██║   ██║██╔══██╗██║╚██╗██║
  ╚██████╔╝╚█████╔╝██║  ██║███████╗███████╗██║  ██║██║  ██║██║  ██║╚██████╔╝██║  ██║██║ ╚████║
   ╚═════╝  ╚════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═══╝

                    M365 DFIR Log Extraction Tool v{version}
                    Mjolnir Security Inc.
                    "The horn that sounds across all worlds"
    """.format(version=VERSION)

    if RICH_AVAILABLE:
        console.print(Panel(
            Text(banner, style="cyan"),
            border_style="bright_cyan",
            padding=(0, 1),
        ))
    else:
        print(banner)


# ══════════════════════════════════════════════════════════════════
# Authentication
# ══════════════════════════════════════════════════════════════════
class GraphAuthenticator:
    """Handles MSAL authentication for Microsoft Graph API."""

    def __init__(self, tenant_id: str, client_id: str, client_secret: str = None, auth_mode: str = "device_code", username: str = None):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.auth_mode = auth_mode
        self.username = username
        self.token_cache = msal.SerializableTokenCache()
        self.access_token = None
        self.token_expiry = None
        self._app = None

    def _get_app(self):
        """Create or return the MSAL application instance."""
        if self._app:
            return self._app

        authority = f"https://login.microsoftonline.com/{self.tenant_id}"

        # Custom HTTP client so MSAL auth requests also carry our User-Agent
        http_client = requests.Session()
        http_client.headers.update({"User-Agent": config.USER_AGENT})

        if self.auth_mode == "client_credentials":
            self._app = msal.ConfidentialClientApplication(
                self.client_id,
                authority=authority,
                client_credential=self.client_secret,
                token_cache=self.token_cache,
                http_client=http_client,
                app_name="MjolnirDFIR_Bot",
                app_version=VERSION,
            )
        else:
            self._app = msal.PublicClientApplication(
                self.client_id,
                authority=authority,
                token_cache=self.token_cache,
                http_client=http_client,
                app_name="MjolnirDFIR_Bot",
                app_version=VERSION,
            )
        return self._app

    def authenticate(self) -> str:
        """Authenticate and return an access token."""
        app = self._get_app()

        if self.auth_mode == "client_credentials":
            return self._auth_client_credentials(app)
        elif self.auth_mode == "ropc":
            return self._auth_ropc(app)
        else:
            return self._auth_device_code(app)

    def _auth_client_credentials(self, app) -> str:
        """Authenticate using client credentials (app-only)."""
        logger.info("Authenticating with client credentials flow...")
        result = app.acquire_token_for_client(scopes=config.APPLICATION_SCOPES)
        return self._process_token_result(result)

    def _auth_device_code(self, app) -> str:
        """Authenticate using device code flow (interactive)."""
        # Try silent token acquisition first
        accounts = app.get_accounts()
        if accounts:
            result = app.acquire_token_silent(config.DELEGATED_SCOPES, account=accounts[0])
            if result and "access_token" in result:
                logger.info("Token acquired silently from cache")
                return self._process_token_result(result)

        # Interactive device code flow
        flow = app.initiate_device_flow(scopes=config.DELEGATED_SCOPES)
        if "user_code" not in flow:
            logger.error(f"Device flow initiation failed: {json.dumps(flow, indent=2)}")
            raise Exception("Failed to initiate device code flow")

        logger.info("=" * 60)
        logger.info("DEVICE CODE AUTHENTICATION")
        logger.info("=" * 60)
        logger.info(f"  Open: {flow['verification_uri']}")
        logger.info(f"  Code: {flow['user_code']}")
        logger.info("=" * 60)

        if RICH_AVAILABLE:
            console.print(Panel(
                f"[bold yellow]Open:[/] {flow['verification_uri']}\n"
                f"[bold yellow]Code:[/] [bold green]{flow['user_code']}[/]",
                title="[bold cyan]Device Code Authentication[/]",
                border_style="yellow",
            ))

        result = app.acquire_token_by_device_flow(flow)
        return self._process_token_result(result)

    def _auth_ropc(self, app) -> str:
        """Authenticate using Resource Owner Password Credentials (username + password)."""
        logger.warning("ROPC auth does NOT support accounts with MFA enabled.")
        logger.info(f"Authenticating as {self.username} via ROPC flow...")

        # Password: env var first, then interactive prompt
        password = os.environ.get("GJALLARHORN_PASSWORD")
        if not password:
            password = getpass.getpass(f"Password for {self.username}: ")

        result = app.acquire_token_by_username_password(
            username=self.username,
            password=password,
            scopes=config.DELEGATED_SCOPES,
        )
        return self._process_token_result(result)

    def _process_token_result(self, result: dict) -> str:
        """Process token acquisition result."""
        if "access_token" in result:
            self.access_token = result["access_token"]
            self.token_expiry = datetime.now(timezone.utc) + timedelta(seconds=result.get("expires_in", 3600))
            logger.info("Authentication successful")
            return self.access_token
        else:
            error = result.get("error", "unknown")
            desc = result.get("error_description", "No description")
            logger.error(f"Authentication failed: {error} - {desc}")
            raise Exception(f"Authentication failed: {error} - {desc}")

    def get_token(self) -> str:
        """Get a valid access token, refreshing if needed."""
        if self.access_token and self.token_expiry and datetime.now(timezone.utc) < self.token_expiry - timedelta(minutes=5):
            return self.access_token
        return self.authenticate()


# ══════════════════════════════════════════════════════════════════
# Graph API Client
# ══════════════════════════════════════════════════════════════════
class GraphClient:
    """Microsoft Graph API client with pagination and retry handling."""

    def __init__(self, authenticator: GraphAuthenticator):
        self.auth = authenticator
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "ConsistencyLevel": "eventual",  # Required for some advanced queries
            "User-Agent": config.USER_AGENT,
        })
        self.request_count = 0
        self.throttle_count = 0

    def _get_headers(self) -> dict:
        """Get request headers with fresh token."""
        return {"Authorization": f"Bearer {self.auth.get_token()}"}

    def get(self, url: str, params: dict = None) -> dict:
        """Make a GET request with retry logic."""
        for attempt in range(config.MAX_RETRIES):
            try:
                time.sleep(config.REQUEST_DELAY)
                self.request_count += 1

                resp = self.session.get(
                    url,
                    headers=self._get_headers(),
                    params=params,
                    timeout=config.REQUEST_TIMEOUT,
                )

                if resp.status_code == 200:
                    return resp.json()
                elif resp.status_code == 429:
                    # Throttled - respect Retry-After header
                    self.throttle_count += 1
                    retry_after = int(resp.headers.get("Retry-After", config.RETRY_BACKOFF_BASE * (2 ** attempt)))
                    logger.warning(f"Throttled (429). Waiting {retry_after}s before retry {attempt + 1}/{config.MAX_RETRIES}")
                    time.sleep(retry_after)
                elif resp.status_code == 401:
                    logger.warning("Token expired, re-authenticating...")
                    self.auth.access_token = None
                    self.auth.authenticate()
                elif resp.status_code == 403:
                    logger.error(f"Forbidden (403): Insufficient permissions for {url}")
                    logger.error(f"Response: {resp.text[:500]}")
                    return None
                elif resp.status_code == 404:
                    logger.warning(f"Not found (404): {url}")
                    return None
                else:
                    logger.error(f"HTTP {resp.status_code} for {url}: {resp.text[:500]}")
                    if attempt < config.MAX_RETRIES - 1:
                        wait = config.RETRY_BACKOFF_BASE * (2 ** attempt)
                        logger.info(f"Retrying in {wait}s...")
                        time.sleep(wait)
                    else:
                        return None

            except requests.exceptions.Timeout:
                logger.warning(f"Request timeout for {url}. Retry {attempt + 1}/{config.MAX_RETRIES}")
                time.sleep(config.RETRY_BACKOFF_BASE * (2 ** attempt))
            except requests.exceptions.ConnectionError as e:
                logger.error(f"Connection error: {e}. Retry {attempt + 1}/{config.MAX_RETRIES}")
                time.sleep(config.RETRY_BACKOFF_BASE * (2 ** attempt))

        logger.error(f"All retries exhausted for {url}")
        return None

    def post(self, url: str, body: dict) -> dict:
        """Make a POST request with retry logic."""
        for attempt in range(config.MAX_RETRIES):
            try:
                time.sleep(config.REQUEST_DELAY)
                self.request_count += 1

                resp = self.session.post(
                    url,
                    headers=self._get_headers(),
                    json=body,
                    timeout=config.REQUEST_TIMEOUT,
                )

                if resp.status_code in (200, 201, 202):
                    return resp.json()
                elif resp.status_code == 429:
                    self.throttle_count += 1
                    retry_after = int(resp.headers.get("Retry-After", config.RETRY_BACKOFF_BASE * (2 ** attempt)))
                    logger.warning(f"Throttled (429). Waiting {retry_after}s...")
                    time.sleep(retry_after)
                elif resp.status_code == 401:
                    logger.warning("Token expired during POST, re-authenticating...")
                    self.auth.access_token = None
                    self.auth.authenticate()
                elif resp.status_code == 403:
                    logger.error(f"Forbidden (403) for POST {url}")
                    return None
                else:
                    logger.error(f"HTTP {resp.status_code} for POST {url}: {resp.text[:500]}")
                    if attempt < config.MAX_RETRIES - 1:
                        time.sleep(config.RETRY_BACKOFF_BASE * (2 ** attempt))
                    else:
                        return None
            except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as e:
                logger.warning(f"Request error: {e}. Retry {attempt + 1}/{config.MAX_RETRIES}")
                time.sleep(config.RETRY_BACKOFF_BASE * (2 ** attempt))

        return None

    def get_all_pages(self, url: str, params: dict = None, max_pages: int = 0) -> list:
        """Retrieve all pages of results from a paginated Graph API endpoint."""
        all_results = []
        page_count = 0

        # Build initial URL with properly encoded params
        if params:
            encoded = urlencode(params, safe="$")
            sep = "&" if "?" in url else "?"
            url = url + sep + encoded

        current_url = url

        while current_url:
            data = self.get(current_url)
            if not data:
                break

            values = data.get("value", [])
            all_results.extend(values)
            page_count += 1

            if page_count % 10 == 0:
                logger.info(f"  ... retrieved {len(all_results)} records ({page_count} pages)")

            # Check for next page
            current_url = data.get("@odata.nextLink")

            if max_pages > 0 and page_count >= max_pages:
                logger.info(f"  Max pages ({max_pages}) reached. Stopping pagination.")
                break

        return all_results


# ══════════════════════════════════════════════════════════════════
# Log Extractors
# ══════════════════════════════════════════════════════════════════
class M365LogExtractor:
    """Extracts all DFIR-relevant logs from Microsoft 365."""

    def __init__(self, client: GraphClient, output_dir: Path, start_date: datetime, end_date: datetime):
        self.client = client
        self.output_dir = output_dir
        self.start_date = start_date
        self.end_date = end_date
        self.start_iso = start_date.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.end_iso = end_date.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.manifest = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "extraction_time": datetime.now(timezone.utc).isoformat(),
            "date_range": {"start": self.start_iso, "end": self.end_iso},
            "tenant_id": config.TENANT_ID,
            "auth_mode": config.AUTH_MODE,
            "extractions": {},
        }

    def save_json(self, filename: str, data, category: str = "general") -> int:
        """Save data to JSON file and update manifest."""
        filepath = self.output_dir / filename
        if isinstance(data, list):
            count = len(data)
        elif isinstance(data, dict):
            count = 1
        else:
            count = 0

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str, ensure_ascii=False)

        # Calculate SHA256
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)

        file_size = os.path.getsize(filepath)

        self.manifest["extractions"][filename] = {
            "category": category,
            "record_count": count,
            "file_size_bytes": file_size,
            "sha256": sha256.hexdigest(),
            "extracted_at": datetime.now(timezone.utc).isoformat(),
        }

        logger.info(f"  ✓ Saved {count} records → {filename} ({file_size:,} bytes)")
        return count

    # ─────────────────────────────────────────────────────────
    # 1. Organization & Tenant Info
    # ─────────────────────────────────────────────────────────
    def extract_organization_info(self):
        """Extract tenant/organization details."""
        logger.info("━" * 60)
        logger.info("Extracting Organization Info...")

        data = self.client.get(f"{config.GRAPH_V1}/organization")
        if data and "value" in data:
            self.save_json("01_organization_info.json", data["value"], "tenant")
        else:
            logger.warning("  Could not retrieve organization info")

    def extract_domains(self):
        """Extract domain configuration."""
        logger.info("Extracting Domain Configuration...")

        data = self.client.get_all_pages(f"{config.GRAPH_V1}/domains")
        self.save_json("02_domains.json", data, "tenant")

    # ─────────────────────────────────────────────────────────
    # 2. Entra ID Sign-In Logs
    # ─────────────────────────────────────────────────────────
    def extract_signin_logs_interactive(self):
        """Extract interactive sign-in logs."""
        logger.info("━" * 60)
        logger.info("Extracting Interactive Sign-In Logs...")

        url = (
            f"{config.GRAPH_V1}/auditLogs/signIns"
            f"?$filter=createdDateTime ge {self.start_iso} and createdDateTime le {self.end_iso}"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=createdDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("03_signin_logs_interactive.json", data, "sign-in")

    def extract_signin_logs_non_interactive(self):
        """Extract non-interactive sign-in logs (background token refresh, etc.)."""
        logger.info("Extracting Non-Interactive Sign-In Logs...")

        url = (
            f"{config.GRAPH_BETA}/auditLogs/signIns"
            f"?$filter=createdDateTime ge {self.start_iso} and createdDateTime le {self.end_iso}"
            f" and signInEventTypes/any(t: t eq 'nonInteractiveUser')"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=createdDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("04_signin_logs_non_interactive.json", data, "sign-in")

    def extract_signin_logs_service_principal(self):
        """Extract service principal sign-in logs."""
        logger.info("Extracting Service Principal Sign-In Logs...")

        url = (
            f"{config.GRAPH_BETA}/auditLogs/signIns"
            f"?$filter=createdDateTime ge {self.start_iso} and createdDateTime le {self.end_iso}"
            f" and signInEventTypes/any(t: t eq 'servicePrincipal')"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=createdDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("05_signin_logs_service_principal.json", data, "sign-in")

    def extract_signin_logs_managed_identity(self):
        """Extract managed identity sign-in logs."""
        logger.info("Extracting Managed Identity Sign-In Logs...")

        url = (
            f"{config.GRAPH_BETA}/auditLogs/signIns"
            f"?$filter=createdDateTime ge {self.start_iso} and createdDateTime le {self.end_iso}"
            f" and signInEventTypes/any(t: t eq 'managedIdentity')"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=createdDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("06_signin_logs_managed_identity.json", data, "sign-in")

    # ─────────────────────────────────────────────────────────
    # 3. Entra ID Directory Audit Logs
    # ─────────────────────────────────────────────────────────
    def extract_directory_audit_logs(self):
        """Extract directory audit logs (user/app/group/role changes, etc.)."""
        logger.info("━" * 60)
        logger.info("Extracting Directory Audit Logs...")

        url = (
            f"{config.GRAPH_V1}/auditLogs/directoryAudits"
            f"?$filter=activityDateTime ge {self.start_iso} and activityDateTime le {self.end_iso}"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=activityDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("07_directory_audit_logs.json", data, "audit")

    # ─────────────────────────────────────────────────────────
    # 4. Unified Audit Log (Purview Audit Search API)
    # ─────────────────────────────────────────────────────────
    def extract_unified_audit_log(self):
        """
        Extract Unified Audit Log using the new Microsoft Purview
        Audit Search Graph API (beta/security/auditLog/queries).

        This is an async API:
        1. POST a search query
        2. Poll for completion
        3. GET the results
        """
        logger.info("━" * 60)
        logger.info("Extracting Unified Audit Log (Purview Audit Search API)...")

        # Build the search query
        search_body = {
            "displayName": f"GJALLARHORN-DFIR-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "filterStartDateTime": self.start_iso,
            "filterEndDateTime": self.end_iso,
        }

        # Add operation filters if specified
        if config.UAL_OPERATIONS:
            search_body["operationFilters"] = config.UAL_OPERATIONS

        # Add record type filters if specified
        if config.UAL_RECORD_TYPES:
            search_body["recordTypeFilters"] = config.UAL_RECORD_TYPES

        # Step 1: Create the search query
        url = f"{config.GRAPH_BETA}/security/auditLog/queries"
        result = self.client.post(url, search_body)

        if not result or "id" not in result:
            logger.error("  Failed to create UAL search query")
            logger.error(f"  This requires AuditLogsQuery.Read.All permission")
            logger.error(f"  and a Purview Audit (Standard/Premium) license")
            self.save_json("08_unified_audit_log.json", [], "unified-audit")
            return

        search_id = result["id"]
        logger.info(f"  UAL search created: {search_id}")
        logger.info(f"  Status: {result.get('status', 'unknown')}")

        # Step 2: Poll for completion
        status_url = f"{config.GRAPH_BETA}/security/auditLog/queries/{search_id}"
        max_poll_attempts = 120  # Up to 10 minutes (5s intervals)
        poll_interval = 5

        for attempt in range(max_poll_attempts):
            time.sleep(poll_interval)
            status = self.client.get(status_url)

            if not status:
                logger.error("  Failed to check search status")
                break

            current_status = status.get("status", "unknown")
            if attempt % 6 == 0:  # Log every 30 seconds
                logger.info(f"  Polling UAL search status: {current_status} (attempt {attempt + 1})")

            if current_status == "succeeded":
                logger.info("  UAL search completed successfully!")
                break
            elif current_status in ("failed", "cancelled"):
                logger.error(f"  UAL search {current_status}")
                self.save_json("08_unified_audit_log.json", [], "unified-audit")
                return
        else:
            logger.error("  UAL search timed out after 10 minutes")
            self.save_json("08_unified_audit_log.json", [], "unified-audit")
            return

        # Step 3: Retrieve results
        results_url = f"{config.GRAPH_BETA}/security/auditLog/queries/{search_id}/records"
        all_records = self.client.get_all_pages(results_url)
        self.save_json("08_unified_audit_log.json", all_records, "unified-audit")

    # ─────────────────────────────────────────────────────────
    # 5. Identity Protection
    # ─────────────────────────────────────────────────────────
    def extract_risk_detections(self):
        """Extract Identity Protection risk detections."""
        logger.info("━" * 60)
        logger.info("Extracting Risk Detections...")

        url = (
            f"{config.GRAPH_V1}/identityProtection/riskDetections"
            f"?$filter=activityDateTime ge {self.start_iso} and activityDateTime le {self.end_iso}"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=activityDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("09_risk_detections.json", data, "identity-protection")

    def extract_risky_users(self):
        """Extract risky users from Identity Protection."""
        logger.info("Extracting Risky Users...")

        url = f"{config.GRAPH_V1}/identityProtection/riskyUsers?$top={config.PAGE_SIZE}"
        data = self.client.get_all_pages(url)
        self.save_json("10_risky_users.json", data, "identity-protection")

    def extract_risky_service_principals(self):
        """Extract risky service principals from Identity Protection."""
        logger.info("Extracting Risky Service Principals...")

        url = f"{config.GRAPH_V1}/identityProtection/riskyServicePrincipals?$top={config.PAGE_SIZE}"
        data = self.client.get_all_pages(url)
        self.save_json("11_risky_service_principals.json", data, "identity-protection")

    def extract_service_principal_risk_detections(self):
        """Extract service principal risk detections."""
        logger.info("Extracting Service Principal Risk Detections...")

        url = (
            f"{config.GRAPH_V1}/identityProtection/servicePrincipalRiskDetections"
            f"?$top={config.PAGE_SIZE}"
        )
        data = self.client.get_all_pages(url)
        self.save_json("12_sp_risk_detections.json", data, "identity-protection")

    # ─────────────────────────────────────────────────────────
    # 6. Conditional Access & Policies
    # ─────────────────────────────────────────────────────────
    def extract_conditional_access_policies(self):
        """Extract Conditional Access policies."""
        logger.info("━" * 60)
        logger.info("Extracting Conditional Access Policies...")

        url = f"{config.GRAPH_V1}/identity/conditionalAccess/policies"
        data = self.client.get_all_pages(url)
        self.save_json("13_conditional_access_policies.json", data, "policies")

    def extract_named_locations(self):
        """Extract named locations used in CA policies."""
        logger.info("Extracting Named Locations...")

        url = f"{config.GRAPH_V1}/identity/conditionalAccess/namedLocations"
        data = self.client.get_all_pages(url)
        self.save_json("14_named_locations.json", data, "policies")

    # ─────────────────────────────────────────────────────────
    # 7. Applications & Service Principals
    # ─────────────────────────────────────────────────────────
    def extract_service_principals(self):
        """Extract all service principals (enterprise apps)."""
        logger.info("━" * 60)
        logger.info("Extracting Service Principals (Enterprise Apps)...")

        url = f"{config.GRAPH_V1}/servicePrincipals?$top={config.PAGE_SIZE}"
        data = self.client.get_all_pages(url)
        self.save_json("15_service_principals.json", data, "applications")

    def extract_app_registrations(self):
        """Extract all app registrations."""
        logger.info("Extracting App Registrations...")

        url = f"{config.GRAPH_V1}/applications?$top={config.PAGE_SIZE}"
        data = self.client.get_all_pages(url)
        self.save_json("16_app_registrations.json", data, "applications")

    def extract_oauth2_permission_grants(self):
        """Extract OAuth2 permission grants (consent grants) — critical for BEC/AiTM."""
        logger.info("Extracting OAuth2 Permission Grants (Consent Grants)...")

        url = f"{config.GRAPH_V1}/oauth2PermissionGrants?$top={config.PAGE_SIZE}"
        data = self.client.get_all_pages(url)
        self.save_json("17_oauth2_permission_grants.json", data, "applications")

    def extract_app_role_assignments(self):
        """Extract app role assignments for service principals."""
        logger.info("Extracting App Role Assignments...")

        # First get all service principals, then their role assignments
        sp_data = self.client.get_all_pages(
            f"{config.GRAPH_V1}/servicePrincipals?$select=id,displayName,appId&$top={config.PAGE_SIZE}"
        )

        all_assignments = []
        for i, sp in enumerate(sp_data, 1):
            if i % 100 == 0:
                logger.info(f"  ... processed {i}/{len(sp_data)} service principals ({len(all_assignments)} assignments so far)")
            sp_id = sp.get("id")
            assignments = self.client.get_all_pages(
                f"{config.GRAPH_V1}/servicePrincipals/{sp_id}/appRoleAssignedTo"
            )
            for a in assignments:
                a["_servicePrincipalDisplayName"] = sp.get("displayName")
                a["_servicePrincipalAppId"] = sp.get("appId")
            all_assignments.extend(assignments)

        self.save_json("18_app_role_assignments.json", all_assignments, "applications")

    # ─────────────────────────────────────────────────────────
    # 8. Directory Roles & Privileged Access
    # ─────────────────────────────────────────────────────────
    def extract_directory_roles(self):
        """Extract directory role definitions and members."""
        logger.info("━" * 60)
        logger.info("Extracting Directory Roles & Assignments...")

        # Get role definitions
        roles = self.client.get_all_pages(f"{config.GRAPH_V1}/directoryRoles")

        # Enrich with members
        roles_with_members = []
        for role in roles:
            role_id = role.get("id")
            members = self.client.get_all_pages(f"{config.GRAPH_V1}/directoryRoles/{role_id}/members")
            role["_members"] = members
            roles_with_members.append(role)

        self.save_json("19_directory_roles.json", roles_with_members, "rbac")

    def extract_privileged_role_assignments(self):
        """Extract role assignments from roleManagement (includes PIM)."""
        logger.info("Extracting Role Assignments (including PIM eligible)...")

        # Active assignments
        active = self.client.get_all_pages(
            f"{config.GRAPH_V1}/roleManagement/directory/roleAssignments"
            f"?$expand=principal&$top={config.PAGE_SIZE}"
        )
        self.save_json("20_role_assignments_active.json", active, "rbac")

        # Eligible assignments (PIM) - beta endpoint
        eligible = self.client.get_all_pages(
            f"{config.GRAPH_BETA}/roleManagement/directory/roleEligibilityScheduleInstances"
            f"?$top={config.PAGE_SIZE}"
        )
        self.save_json("21_role_assignments_eligible_pim.json", eligible, "rbac")

    # ─────────────────────────────────────────────────────────
    # 9. Users
    # ─────────────────────────────────────────────────────────
    def extract_users(self):
        """Extract all user accounts with relevant attributes."""
        logger.info("━" * 60)
        logger.info("Extracting User Directory...")

        select_fields = (
            "id,displayName,userPrincipalName,mail,accountEnabled,"
            "createdDateTime,lastPasswordChangeDateTime,signInActivity,"
            "userType,onPremisesSyncEnabled,onPremisesLastSyncDateTime,"
            "assignedLicenses,assignedPlans,provisionedPlans,"
            "proxyAddresses,otherMails,mobilePhone,jobTitle,department,"
            "companyName,city,country,officeLocation"
        )

        url = (
            f"{config.GRAPH_BETA}/users"
            f"?$select={select_fields}"
            f"&$top={config.PAGE_SIZE}"
        )
        data = self.client.get_all_pages(url)
        self.save_json("22_users.json", data, "directory")

    # ─────────────────────────────────────────────────────────
    # 10. Per-User Mailbox Investigation
    # ─────────────────────────────────────────────────────────
    def extract_inbox_rules(self, user_upn: str) -> list:
        """Extract inbox rules for a specific user."""
        url = f"{config.GRAPH_V1}/users/{user_upn}/mailFolders/inbox/messageRules"
        data = self.client.get_all_pages(url)
        return data

    def extract_mailbox_settings(self, user_upn: str) -> dict:
        """Extract mailbox settings (auto-replies, forwarding, etc.)."""
        url = f"{config.GRAPH_V1}/users/{user_upn}/mailboxSettings"
        data = self.client.get(url)
        return data

    def extract_mail_forwarding(self, user_upn: str) -> dict:
        """Check for mail forwarding configuration."""
        url = (
            f"{config.GRAPH_BETA}/users/{user_upn}"
            f"?$select=id,displayName,userPrincipalName,mail"
        )
        user_data = self.client.get(url)

        # Also check transport rules / forwarding via mailbox settings
        settings = self.extract_mailbox_settings(user_upn)

        status = "success"
        if user_data is None and settings is None:
            status = "failed"
        elif user_data is None or settings is None:
            status = "partial"

        return {
            "_extraction_status": status,
            "user": user_data,
            "mailboxSettings": settings,
        }

    def extract_user_registered_auth_methods(self, user_upn: str) -> list:
        """Extract registered authentication methods for a user."""
        url = f"{config.GRAPH_V1}/users/{user_upn}/authentication/methods"
        data = self.client.get_all_pages(url)
        return data

    def extract_target_users(self):
        """Run deep-dive extraction for specified target users."""
        if not config.TARGET_USERS:
            logger.info("No target users specified. Skipping per-user extraction.")
            return

        logger.info("━" * 60)
        logger.info(f"Extracting Per-User Data for {len(config.TARGET_USERS)} Target Users...")

        all_user_data = []

        for upn in config.TARGET_USERS:
            logger.info(f"  Investigating: {upn}")

            user_investigation = {
                "userPrincipalName": upn,
                "investigation_time": datetime.now(timezone.utc).isoformat(),
            }

            # Inbox Rules
            logger.info(f"    → Inbox rules")
            user_investigation["inboxRules"] = self.extract_inbox_rules(upn) or []

            # Mailbox Settings & Forwarding
            logger.info(f"    → Mailbox settings & forwarding")
            forwarding = self.extract_mail_forwarding(upn)
            user_investigation["mailForwarding"] = forwarding or {}

            # Authentication Methods
            logger.info(f"    → Authentication methods")
            user_investigation["authMethods"] = self.extract_user_registered_auth_methods(upn) or []

            # Recent sign-ins for this specific user
            logger.info(f"    → Recent sign-ins")
            safe_upn = _sanitize_odata_string(upn)
            signin_url = (
                f"{config.GRAPH_V1}/auditLogs/signIns"
                f"?$filter=userPrincipalName eq '{safe_upn}'"
                f" and createdDateTime ge {self.start_iso}"
                f" and createdDateTime le {self.end_iso}"
                f"&$top={config.PAGE_SIZE}"
                f"&$orderby=createdDateTime desc"
            )
            user_investigation["signIns"] = self.client.get_all_pages(signin_url)

            all_user_data.append(user_investigation)

        self.save_json("23_target_user_investigations.json", all_user_data, "user-investigation")

    # ─────────────────────────────────────────────────────────
    # 11. Security Alerts
    # ─────────────────────────────────────────────────────────
    def extract_security_alerts(self):
        """Extract security alerts from Microsoft Defender / Sentinel."""
        logger.info("━" * 60)
        logger.info("Extracting Security Alerts...")

        # v2 alerts (newer API)
        url = (
            f"{config.GRAPH_V1}/security/alerts_v2"
            f"?$filter=createdDateTime ge {self.start_iso} and createdDateTime le {self.end_iso}"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=createdDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("24_security_alerts.json", data, "security")

    def extract_security_incidents(self):
        """Extract security incidents."""
        logger.info("Extracting Security Incidents...")

        url = (
            f"{config.GRAPH_V1}/security/incidents"
            f"?$filter=createdDateTime ge {self.start_iso} and createdDateTime le {self.end_iso}"
            f"&$top={config.PAGE_SIZE}"
            f"&$orderby=createdDateTime desc"
        )
        data = self.client.get_all_pages(url)
        self.save_json("25_security_incidents.json", data, "security")

    # ─────────────────────────────────────────────────────────
    # 12. Additional DFIR Artifacts
    # ─────────────────────────────────────────────────────────
    def extract_admin_consent_requests(self):
        """Extract admin consent request policies and pending requests."""
        logger.info("Extracting Admin Consent Requests...")

        url = f"{config.GRAPH_V1}/identityGovernance/appConsent/appConsentRequests"
        data = self.client.get_all_pages(url)
        self.save_json("26_admin_consent_requests.json", data, "governance")

    def extract_cross_tenant_access(self):
        """Extract cross-tenant access settings."""
        logger.info("Extracting Cross-Tenant Access Settings...")

        url = f"{config.GRAPH_V1}/policies/crossTenantAccessPolicy"
        data = self.client.get(url)
        if data:
            self.save_json("27_cross_tenant_access_policy.json", data, "policies")

        # Partners
        partners = self.client.get_all_pages(
            f"{config.GRAPH_V1}/policies/crossTenantAccessPolicy/partners"
        )
        self.save_json("28_cross_tenant_partners.json", partners, "policies")

    def extract_authentication_methods_policy(self):
        """Extract tenant-wide authentication methods policy."""
        logger.info("Extracting Authentication Methods Policy...")

        url = f"{config.GRAPH_V1}/policies/authenticationMethodsPolicy"
        data = self.client.get(url)
        if data:
            self.save_json("29_auth_methods_policy.json", data, "policies")

    def extract_groups(self):
        """Extract security groups and their members (important for privilege analysis)."""
        logger.info("Extracting Security Groups...")

        url = (
            f"{config.GRAPH_V1}/groups"
            f"?$filter=securityEnabled eq true"
            f"&$select=id,displayName,description,groupTypes,securityEnabled,mailEnabled,"
            f"createdDateTime,onPremisesSyncEnabled,membershipRule"
            f"&$top={config.PAGE_SIZE}"
        )
        data = self.client.get_all_pages(url)
        self.save_json("30_security_groups.json", data, "directory")

    # ─────────────────────────────────────────────────────────
    # HTML Report
    # ─────────────────────────────────────────────────────────
    def generate_html_report(self) -> Path:
        """Generate a self-contained HTML extraction report for case documentation."""
        manifest = self.manifest
        report_path = self.output_dir / "GJALLARHORN_REPORT.html"

        def esc(v):
            return html_module.escape(str(v))

        total_records = sum(e["record_count"] for e in manifest["extractions"].values())
        total_size = sum(e["file_size_bytes"] for e in manifest["extractions"].values())
        duration = manifest.get("extraction_duration_seconds", 0)

        _CAT_COLORS = {
            "tenant": "#4FC3F7", "sign-in": "#81C784", "audit": "#FFD54F",
            "unified-audit": "#FFB74D", "identity-protection": "#EF5350",
            "policies": "#CE93D8", "applications": "#4DB6AC", "rbac": "#F48FB1",
            "directory": "#80DEEA", "user-investigation": "#FFCC02",
            "security": "#FF7043", "governance": "#A5D6A7", "general": "#B0BEC5",
        }

        def badge(cat):
            c = _CAT_COLORS.get(cat, "#B0BEC5")
            return (f'<span class="badge" style="background:{c}1a;color:{c};'
                    f'border:1px solid {c}40">{esc(cat)}</span>')

        def fmt_size(b):
            return f"{b/1024:.1f} KB" if b < 1_048_576 else f"{b/1_048_576:.1f} MB"

        # --- file rows ---
        file_rows = []
        for fname, info in sorted(manifest["extractions"].items()):
            h = info["sha256"]
            file_rows.append(
                f"<tr>"
                f"<td class='fn'>{esc(fname)}</td>"
                f"<td>{badge(info['category'])}</td>"
                f"<td class='num'>{info['record_count']:,}</td>"
                f"<td class='num'>{fmt_size(info['file_size_bytes'])}</td>"
                f"<td class='hash'>{h[:16]}…{h[-8:]}</td>"
                f"<td class='ts'>{esc(info['extracted_at'][:19])}Z</td>"
                f"</tr>"
            )

        # --- category summary rows ---
        cats: dict = {}
        for info in manifest["extractions"].values():
            c = info["category"]
            cats.setdefault(c, {"files": 0, "records": 0, "size": 0})
            cats[c]["files"] += 1
            cats[c]["records"] += info["record_count"]
            cats[c]["size"] += info["file_size_bytes"]

        cat_rows = [
            f"<tr><td>{badge(c)}</td>"
            f"<td class='num'>{s['files']}</td>"
            f"<td class='num'>{s['records']:,}</td>"
            f"<td class='num'>{fmt_size(s['size'])}</td></tr>"
            for c, s in sorted(cats.items())
        ]

        # --- chain-of-custody rows ---
        coc_rows = [
            f"<tr><td class='fn'>{esc(fn)}</td>"
            f"<td class='hash full'>{esc(info['sha256'])}</td>"
            f"<td class='num'>{info['record_count']:,}</td></tr>"
            for fn, info in sorted(manifest["extractions"].items())
        ]

        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GJALLARHORN Report &mdash; {esc(manifest.get("tenant_id","Unknown Tenant"))}</title>
<style>
:root{{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--bd:#30363d;--tx:#e6edf3;--tx2:#8b949e;
  --cy:#58a6ff;--gr:#3fb950;--yl:#d29922;--rd:#f85149;--pu:#bc8cff}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--tx);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;font-size:14px;line-height:1.6}}
a{{color:var(--cy);text-decoration:none}}
.wrap{{max-width:1400px;margin:0 auto;padding:24px}}
.hdr{{text-align:center;padding:44px 20px 36px;border-bottom:1px solid var(--bd);margin-bottom:28px}}
.hdr h1{{font-size:3em;color:var(--cy);letter-spacing:.18em;font-weight:700;font-family:monospace}}
.hdr .sub{{color:var(--tx2);margin-top:8px;font-size:1.05em}}
.hdr .tag{{color:var(--cy);opacity:.65;font-style:italic;margin-top:4px}}
.sec{{background:var(--bg2);border:1px solid var(--bd);border-radius:8px;margin-bottom:22px;overflow:hidden}}
.sec-hdr{{background:var(--bg3);padding:12px 18px;border-bottom:1px solid var(--bd);display:flex;align-items:center;gap:8px}}
.sec-hdr h2{{font-size:.8em;font-weight:600;text-transform:uppercase;letter-spacing:.1em;color:var(--tx2)}}
.sec-hdr .ic{{color:var(--cy)}}
.body{{padding:18px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:14px}}
.card{{background:var(--bg3);border:1px solid var(--bd);border-radius:6px;padding:14px 16px}}
.card .lbl{{color:var(--tx2);font-size:.7em;text-transform:uppercase;letter-spacing:.1em;margin-bottom:5px}}
.card .val{{font-family:monospace;word-break:break-all}}
.card .val.hi{{color:var(--cy)}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px}}
.stat{{background:var(--bg3);border:1px solid var(--bd);border-radius:6px;padding:16px;text-align:center}}
.stat .sv{{font-size:2em;font-weight:700;color:var(--cy);font-family:monospace}}
.stat .sl{{color:var(--tx2);font-size:.75em;margin-top:3px;text-transform:uppercase;letter-spacing:.07em}}
table{{width:100%;border-collapse:collapse}}
th{{background:var(--bg3);color:var(--tx2);font-size:.7em;text-transform:uppercase;letter-spacing:.08em;padding:9px 12px;text-align:left;border-bottom:1px solid var(--bd)}}
td{{padding:9px 12px;border-bottom:1px solid var(--bd);vertical-align:middle}}
tr:last-child td{{border-bottom:none}}
tr:hover td{{background:var(--bg3)}}
.fn{{font-family:monospace;font-size:.85em;color:var(--cy)}}
.hash{{font-family:monospace;font-size:.78em;color:var(--tx2)}}
.hash.full{{font-size:.72em;word-break:break-all}}
.num{{text-align:right;font-family:monospace}}
.ts{{font-family:monospace;font-size:.78em;color:var(--tx2)}}
.badge{{display:inline-block;padding:2px 8px;border-radius:12px;font-size:.72em;font-weight:500;white-space:nowrap}}
.ftr{{text-align:center;padding:22px;color:var(--tx2);border-top:1px solid var(--bd);font-size:.82em}}
@media(max-width:640px){{.grid{{grid-template-columns:1fr}}.stats{{grid-template-columns:repeat(2,1fr)}}}}
</style>
</head>
<body>
<div class="wrap">

<div class="hdr">
  <h1>&#9889; GJALLARHORN</h1>
  <div class="sub">M365 DFIR Log Extraction Report &mdash; v{esc(VERSION)}</div>
  <div class="tag">Mjolnir Security Inc. &mdash; &#8220;The horn that sounds across all worlds&#8221;</div>
</div>

<div class="sec">
  <div class="sec-hdr"><span class="ic">&#9658;</span><h2>Extraction Metadata</h2></div>
  <div class="body">
    <div class="grid">
      <div class="card"><div class="lbl">Tenant ID</div><div class="val hi">{esc(manifest.get("tenant_id","N/A"))}</div></div>
      <div class="card"><div class="lbl">Auth Mode</div><div class="val">{esc(manifest.get("auth_mode","N/A"))}</div></div>
      <div class="card"><div class="lbl">Date Range Start</div><div class="val">{esc(manifest["date_range"]["start"])}</div></div>
      <div class="card"><div class="lbl">Date Range End</div><div class="val">{esc(manifest["date_range"]["end"])}</div></div>
      <div class="card"><div class="lbl">Extraction Started</div><div class="val">{esc(manifest.get("extraction_time","N/A")[:19])}Z</div></div>
      <div class="card"><div class="lbl">Extraction Completed</div><div class="val">{esc(str(manifest.get("completed_at","N/A"))[:19])}Z</div></div>
      <div class="card"><div class="lbl">Tool Version</div><div class="val">{esc(manifest.get("version",VERSION))}</div></div>
      <div class="card"><div class="lbl">Output Directory</div><div class="val">{esc(str(self.output_dir))}</div></div>
    </div>
  </div>
</div>

<div class="sec">
  <div class="sec-hdr"><span class="ic">&#9658;</span><h2>Extraction Statistics</h2></div>
  <div class="body">
    <div class="stats">
      <div class="stat"><div class="sv">{total_records:,}</div><div class="sl">Total Records</div></div>
      <div class="stat"><div class="sv">{fmt_size(total_size)}</div><div class="sl">Total Data Size</div></div>
      <div class="stat"><div class="sv">{len(manifest["extractions"])}</div><div class="sl">Files Extracted</div></div>
      <div class="stat"><div class="sv">{manifest.get("api_requests_made",0):,}</div><div class="sl">API Requests</div></div>
      <div class="stat"><div class="sv">{manifest.get("throttle_events",0)}</div><div class="sl">Throttle Events</div></div>
      <div class="stat"><div class="sv">{duration:.0f}s</div><div class="sl">Duration</div></div>
    </div>
  </div>
</div>

<div class="sec">
  <div class="sec-hdr"><span class="ic">&#9658;</span><h2>Category Breakdown</h2></div>
  <div class="body" style="padding:0">
    <table>
      <thead><tr><th>Category</th><th>Files</th><th>Records</th><th>Size</th></tr></thead>
      <tbody>{"".join(cat_rows)}</tbody>
    </table>
  </div>
</div>

<div class="sec">
  <div class="sec-hdr"><span class="ic">&#9658;</span><h2>Extracted Files</h2></div>
  <div class="body" style="padding:0">
    <table>
      <thead><tr><th>Filename</th><th>Category</th><th>Records</th><th>Size</th><th>SHA256 (preview)</th><th>Extracted At</th></tr></thead>
      <tbody>{"".join(file_rows)}</tbody>
    </table>
  </div>
</div>

<div class="sec">
  <div class="sec-hdr"><span class="ic">&#9658;</span><h2>Chain of Custody &mdash; Full SHA256 Hashes</h2></div>
  <div class="body" style="padding:0">
    <table>
      <thead><tr><th>Filename</th><th>SHA256</th><th>Records</th></tr></thead>
      <tbody>{"".join(coc_rows)}</tbody>
    </table>
  </div>
</div>

<div class="ftr">
  <p>Generated by <strong>GJALLARHORN v{esc(VERSION)}</strong> &mdash; Mjolnir Security Inc.</p>
  <p style="margin-top:4px">Report generated {esc(generated_at)}</p>
</div>

</div>
</body>
</html>"""

        with open(report_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"  ✓ HTML report saved → {report_path}")
        return report_path

    # ─────────────────────────────────────────────────────────
    # Manifest & Summary
    # ─────────────────────────────────────────────────────────
    def save_manifest(self):
        """Save the extraction manifest with hashes and metadata."""
        self.manifest["completed_at"] = datetime.now(timezone.utc).isoformat()
        self.manifest["api_requests_made"] = self.client.request_count
        self.manifest["throttle_events"] = self.client.throttle_count

        manifest_path = self.output_dir / "00_EXTRACTION_MANIFEST.json"
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(self.manifest, f, indent=2, default=str)

        logger.info(f"Manifest saved → {manifest_path}")

    def print_summary(self):
        """Print extraction summary."""
        logger.info("")
        logger.info("═" * 60)
        logger.info("EXTRACTION SUMMARY")
        logger.info("═" * 60)

        total_records = 0
        total_size = 0

        if RICH_AVAILABLE:
            table = Table(title="Extraction Results", border_style="cyan")
            table.add_column("File", style="white")
            table.add_column("Category", style="yellow")
            table.add_column("Records", justify="right", style="green")
            table.add_column("Size", justify="right", style="blue")

            for filename, info in sorted(self.manifest["extractions"].items()):
                records = info["record_count"]
                size = info["file_size_bytes"]
                total_records += records
                total_size += size
                table.add_row(
                    filename,
                    info["category"],
                    f"{records:,}",
                    f"{size:,} B",
                )

            table.add_row("─" * 20, "─" * 10, "─" * 10, "─" * 10)
            table.add_row("TOTAL", "", f"{total_records:,}", f"{total_size:,} B")
            console.print(table)
        else:
            for filename, info in sorted(self.manifest["extractions"].items()):
                records = info["record_count"]
                size = info["file_size_bytes"]
                total_records += records
                total_size += size
                logger.info(f"  {filename}: {records:,} records ({size:,} bytes)")

            logger.info(f"\n  TOTAL: {total_records:,} records ({total_size:,} bytes)")

        logger.info(f"\n  API Requests Made: {self.client.request_count:,}")
        logger.info(f"  Throttle Events: {self.client.throttle_count}")
        logger.info(f"  Output Directory: {self.output_dir}")
        logger.info("═" * 60)


# ══════════════════════════════════════════════════════════════════
# Interactive Credential Setup
# ══════════════════════════════════════════════════════════════════

_AUTH_MODES = {
    "1": ("device_code",        "Interactive browser/device auth (recommended for DFIR)"),
    "2": ("client_credentials", "App-only with client secret (automation/CI)"),
    "3": ("ropc",               "Username + password, no MFA (Global Admin accounts)"),
}


def _save_config_values():
    """Persist TENANT_ID, CLIENT_ID, AUTH_MODE, and USERNAME back into config.py."""
    config_path = Path(__file__).parent / "config.py"
    try:
        content = config_path.read_text(encoding="utf-8")
        for key, value in [
            ("TENANT_ID", config.TENANT_ID),
            ("CLIENT_ID", config.CLIENT_ID),
            ("AUTH_MODE", config.AUTH_MODE),
            ("USERNAME", config.USERNAME or ""),
        ]:
            content = re.sub(
                rf'^({re.escape(key)}\s*=\s*)"[^"]*"',
                f'\\1"{value}"',
                content,
                flags=re.MULTILINE,
            )
        config_path.write_text(content, encoding="utf-8")
        logger.info("  ✓ Non-sensitive credentials saved to config.py")
    except Exception as exc:
        logger.warning(f"Could not save config.py: {exc}")


def interactive_credential_setup():
    """
    Interactive wizard that collects Entra ID credentials from the operator.
    Called automatically when TENANT_ID/CLIENT_ID are absent, or explicitly
    via the --setup CLI flag.
    """
    if RICH_AVAILABLE:
        console.print(Panel(
            "[yellow]No credentials found in config.py[/]\n"
            "[white]Enter your Microsoft Entra ID app registration details.[/]\n"
            "[dim]Tip: set [bold]GJALLARHORN_CLIENT_SECRET[/] env var to avoid "
            "storing secrets on disk.[/]",
            title="[bold cyan]Interactive Credential Setup[/]",
            border_style="yellow",
            padding=(1, 2),
        ))
    else:
        print("\n" + "=" * 60)
        print("INTERACTIVE CREDENTIAL SETUP")
        print("=" * 60)
        print("Enter your Microsoft Entra ID credentials.")

    # --- Auth mode ---
    print("\nAuthentication Mode:")
    for key, (mode, desc) in _AUTH_MODES.items():
        marker = " [current]" if mode == config.AUTH_MODE else ""
        print(f"  {key}. {mode:<22} {desc}{marker}")

    while True:
        choice = input(f"\nSelect mode [1/2/3] (default: 1): ").strip() or "1"
        if choice in _AUTH_MODES:
            config.AUTH_MODE = _AUTH_MODES[choice][0]
            break
        print("  Please enter 1, 2, or 3.")

    # --- Tenant ID ---
    print()
    while True:
        val = input("Tenant ID (GUID or domain, e.g. contoso.onmicrosoft.com): ").strip()
        if val:
            config.TENANT_ID = val
            break
        print("  Tenant ID is required.")

    # --- Client ID ---
    while True:
        val = input("Client ID (App Registration Application ID):               ").strip()
        if val:
            config.CLIENT_ID = val
            break
        print("  Client ID is required.")

    # --- Mode-specific fields ---
    if config.AUTH_MODE == "client_credentials":
        config.CLIENT_SECRET = getpass.getpass("Client Secret:                                            ")
        if not config.CLIENT_SECRET:
            logger.error("Client Secret is required for client_credentials flow.")
            sys.exit(1)
    elif config.AUTH_MODE == "ropc":
        print()
        while True:
            val = input("Username (Global Admin UPN, e.g. admin@contoso.com):    ").strip()
            if val:
                config.USERNAME = val
                break
            print("  Username is required for ROPC flow.")

    # --- Optional: persist non-sensitive values ---
    print()
    save = input("Save Tenant ID, Client ID, Auth Mode to config.py? [y/N]: ").strip().lower()
    if save == "y":
        _save_config_values()
        print("  NOTE: Client Secret is never written to disk. "
              "Use the GJALLARHORN_CLIENT_SECRET environment variable.")


# ══════════════════════════════════════════════════════════════════
# Main Execution
# ══════════════════════════════════════════════════════════════════
def parse_args():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} - M365 DFIR Log Extraction Tool v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Extract last 30 days of logs (default)
  python3 gjallarhorn.py

  # Extract logs for a specific date range
  python3 gjallarhorn.py --start 2025-01-01 --end 2025-01-31

  # Extract with target user investigation
  python3 gjallarhorn.py --users user@contoso.com admin@contoso.com

  # Use client credentials auth
  python3 gjallarhorn.py --auth client_credentials

  # Use ROPC auth (Global Admin, no MFA)
  python3 gjallarhorn.py --auth ropc --username admin@contoso.com

  # Skip specific log sources
  python3 gjallarhorn.py --skip ual security

  # Only extract specific log sources
  python3 gjallarhorn.py --only signin audit risk

  # Custom output directory
  python3 gjallarhorn.py --output /cases/CASE-2025-001/m365-logs

  # Override config settings via CLI
  python3 gjallarhorn.py --tenant-id abc123 --client-id def456
        """,
    )

    parser.add_argument("--tenant-id", help="Azure AD Tenant ID (overrides config.py)")
    parser.add_argument("--client-id", help="App Registration Client ID (overrides config.py)")
    parser.add_argument("--client-secret", help="Client Secret for app-only auth (overrides config.py). "
                        "Prefer GJALLARHORN_CLIENT_SECRET env var to avoid leaking in process list.")
    parser.add_argument("--auth", choices=["device_code", "client_credentials", "ropc"],
                        help="Authentication mode (overrides config.py)")
    parser.add_argument("--username", help="Username (UPN) for ROPC auth flow (overrides config.py)")

    parser.add_argument("--start", help="Start date (YYYY-MM-DD or ISO format)")
    parser.add_argument("--end", help="End date (YYYY-MM-DD or ISO format)")
    parser.add_argument("--days", type=int, help=f"Days to look back (default: {config.DEFAULT_LOOKBACK_DAYS})")

    parser.add_argument("--users", nargs="+", help="Target user UPNs for deep investigation")

    parser.add_argument("--output", "-o", help="Output directory path")
    parser.add_argument("--case-id", help="Case identifier for output directory naming")

    parser.add_argument("--skip", nargs="+", help="Skip specific extraction modules",
                        choices=["org", "signin", "audit", "ual", "risk", "policies",
                                 "apps", "roles", "users", "mailbox", "security",
                                 "groups", "governance"])
    parser.add_argument("--only", nargs="+", help="Only run specific extraction modules",
                        choices=["org", "signin", "audit", "ual", "risk", "policies",
                                 "apps", "roles", "users", "mailbox", "security",
                                 "groups", "governance"])

    parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose/debug logging")

    parser.add_argument("--no-html-report", action="store_true",
                        help="Skip generating the HTML extraction report")
    parser.add_argument("--setup", action="store_true",
                        help="Run the interactive credential setup wizard before extracting")

    return parser.parse_args()


def should_run(module: str, skip_list: list, only_list: list) -> bool:
    """Determine if a module should run based on skip/only filters."""
    if only_list:
        return module in only_list
    if skip_list:
        return module not in skip_list
    return True


def main():
    args = parse_args()
    print_banner()

    # ─── Override config with CLI args ─────────────────────
    if args.tenant_id:
        config.TENANT_ID = args.tenant_id
    if args.client_id:
        config.CLIENT_ID = args.client_id

    # Client secret: env var > CLI arg > config.py
    env_secret = os.environ.get("GJALLARHORN_CLIENT_SECRET")
    if env_secret:
        config.CLIENT_SECRET = env_secret
    elif args.client_secret:
        logger.warning("Client secret passed via CLI is visible in process listings (ps aux). "
                       "Prefer the GJALLARHORN_CLIENT_SECRET environment variable.")
        config.CLIENT_SECRET = args.client_secret

    if args.auth:
        config.AUTH_MODE = args.auth
    if args.username:
        config.USERNAME = args.username
    if args.users:
        config.TARGET_USERS = args.users

    # ─── Interactive credential setup ────────────────────
    # Triggered explicitly via --setup, or automatically when credentials are absent.
    if args.setup:
        interactive_credential_setup()
    elif not config.TENANT_ID or not config.CLIENT_ID:
        if sys.stdin.isatty():
            logger.warning("Credentials not found in config.py — launching interactive setup.")
            interactive_credential_setup()
        else:
            logger.error("TENANT_ID and CLIENT_ID are required.")
            logger.error("Set them in config.py or pass via --tenant-id / --client-id, "
                         "or run interactively to use the setup wizard.")
            sys.exit(1)

    # ─── Final credential validation ─────────────────────
    if not config.TENANT_ID or not config.CLIENT_ID:
        logger.error("Credentials still incomplete after setup. Aborting.")
        sys.exit(1)

    if config.AUTH_MODE == "client_credentials" and not config.CLIENT_SECRET:
        logger.warning("CLIENT_SECRET is required for client_credentials auth mode.")
        config.CLIENT_SECRET = getpass.getpass("Client Secret: ")

    if config.AUTH_MODE == "ropc" and not config.USERNAME:
        logger.error("USERNAME is required for ROPC auth mode.")
        logger.error("Set it in config.py or pass via --username")
        sys.exit(1)

    # ─── Date range ───────────────────────────────────────
    end_date = datetime.now(timezone.utc)
    if args.end:
        end_date = dateutil_parser.parse(args.end)
        if end_date.tzinfo is None:
            end_date = end_date.replace(tzinfo=timezone.utc)

    if args.start:
        start_date = dateutil_parser.parse(args.start)
        if start_date.tzinfo is None:
            start_date = start_date.replace(tzinfo=timezone.utc)
    else:
        days = args.days or config.DEFAULT_LOOKBACK_DAYS
        start_date = end_date - timedelta(days=days)

    # ─── Output directory ─────────────────────────────────
    if args.output:
        output_dir = Path(args.output)
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        case_id = args.case_id or "EXTRACT"
        dir_name = f"GJALLARHORN_{case_id}_{timestamp}"
        output_dir = Path.cwd() / dir_name

    output_dir.mkdir(parents=True, exist_ok=True)

    # ─── Setup logging ────────────────────────────────────
    setup_logging(output_dir, args.verbose)

    logger.info(f"{TOOL_NAME} v{VERSION} - M365 DFIR Log Extraction")
    logger.info(f"Tenant: {config.TENANT_ID}")
    logger.info(f"Date Range: {start_date.strftime('%Y-%m-%d %H:%M')} → {end_date.strftime('%Y-%m-%d %H:%M')} UTC")
    logger.info(f"Auth Mode: {config.AUTH_MODE}")
    logger.info(f"Output: {output_dir}")
    if config.TARGET_USERS:
        logger.info(f"Target Users: {', '.join(config.TARGET_USERS)}")
    logger.info("")

    # ─── Authenticate ─────────────────────────────────────
    try:
        authenticator = GraphAuthenticator(
            tenant_id=config.TENANT_ID,
            client_id=config.CLIENT_ID,
            client_secret=config.CLIENT_SECRET,
            auth_mode=config.AUTH_MODE,
            username=config.USERNAME,
        )
        authenticator.authenticate()
    except Exception as e:
        logger.error(f"Authentication failed: {e}")
        sys.exit(1)

    # ─── Initialize client and extractor ──────────────────
    client = GraphClient(authenticator)
    extractor = M365LogExtractor(client, output_dir, start_date, end_date)

    skip = args.skip or []
    only = args.only or []

    extraction_start = time.time()

    # ─── Build extraction steps ──────────────────────────
    extraction_steps = []

    if should_run("org", skip, only):
        extraction_steps.append(("Organization Info", extractor.extract_organization_info))
        extraction_steps.append(("Domain Configuration", extractor.extract_domains))

    if should_run("signin", skip, only):
        extraction_steps.append(("Interactive Sign-In Logs", extractor.extract_signin_logs_interactive))
        extraction_steps.append(("Non-Interactive Sign-In Logs", extractor.extract_signin_logs_non_interactive))
        extraction_steps.append(("Service Principal Sign-In Logs", extractor.extract_signin_logs_service_principal))
        extraction_steps.append(("Managed Identity Sign-In Logs", extractor.extract_signin_logs_managed_identity))

    if should_run("audit", skip, only):
        extraction_steps.append(("Directory Audit Logs", extractor.extract_directory_audit_logs))

    if should_run("ual", skip, only):
        extraction_steps.append(("Unified Audit Log", extractor.extract_unified_audit_log))

    if should_run("risk", skip, only):
        extraction_steps.append(("Risk Detections", extractor.extract_risk_detections))
        extraction_steps.append(("Risky Users", extractor.extract_risky_users))
        extraction_steps.append(("Risky Service Principals", extractor.extract_risky_service_principals))
        extraction_steps.append(("SP Risk Detections", extractor.extract_service_principal_risk_detections))

    if should_run("policies", skip, only):
        extraction_steps.append(("Conditional Access Policies", extractor.extract_conditional_access_policies))
        extraction_steps.append(("Named Locations", extractor.extract_named_locations))
        extraction_steps.append(("Cross-Tenant Access", extractor.extract_cross_tenant_access))
        extraction_steps.append(("Auth Methods Policy", extractor.extract_authentication_methods_policy))

    if should_run("apps", skip, only):
        extraction_steps.append(("Service Principals", extractor.extract_service_principals))
        extraction_steps.append(("App Registrations", extractor.extract_app_registrations))
        extraction_steps.append(("OAuth2 Permission Grants", extractor.extract_oauth2_permission_grants))
        extraction_steps.append(("App Role Assignments", extractor.extract_app_role_assignments))

    if should_run("roles", skip, only):
        extraction_steps.append(("Directory Roles", extractor.extract_directory_roles))
        extraction_steps.append(("Privileged Role Assignments", extractor.extract_privileged_role_assignments))

    if should_run("users", skip, only):
        extraction_steps.append(("User Directory", extractor.extract_users))

    if should_run("mailbox", skip, only):
        extraction_steps.append(("Target User Investigations", extractor.extract_target_users))

    if should_run("security", skip, only):
        extraction_steps.append(("Security Alerts", extractor.extract_security_alerts))
        extraction_steps.append(("Security Incidents", extractor.extract_security_incidents))

    if should_run("groups", skip, only):
        extraction_steps.append(("Security Groups", extractor.extract_groups))

    if should_run("governance", skip, only):
        extraction_steps.append(("Admin Consent Requests", extractor.extract_admin_consent_requests))

    # ─── Run extractions with progress ───────────────────
    try:
        if RICH_AVAILABLE:
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold cyan]{task.description}"),
                BarColumn(bar_width=30),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                task = progress.add_task("Extracting logs...", total=len(extraction_steps))
                for step_name, step_func in extraction_steps:
                    progress.update(task, description=f"Extracting {step_name}...")
                    step_func()
                    progress.advance(task)
        else:
            for i, (step_name, step_func) in enumerate(extraction_steps, 1):
                logger.info(f"[{i}/{len(extraction_steps)}] Extracting {step_name}...")
                step_func()

    except KeyboardInterrupt:
        logger.warning("\nExtraction interrupted by user (Ctrl+C)")
        logger.warning("Saving partial results...")
    except Exception as e:
        logger.error(f"Extraction error: {e}", exc_info=True)

    # ─── Save manifest & summary ──────────────────────────
    extraction_time = time.time() - extraction_start
    extractor.manifest["extraction_duration_seconds"] = round(extraction_time, 2)
    extractor.save_manifest()
    extractor.print_summary()

    # ─── HTML Report ──────────────────────────────────────
    report_path = None
    if not args.no_html_report:
        report_path = extractor.generate_html_report()

    logger.info(f"\nExtraction completed in {extraction_time:.1f} seconds")
    logger.info(f"All logs saved to: {output_dir}")

    if RICH_AVAILABLE:
        body = (
            f"[green]Extraction complete![/]\n"
            f"[white]Output:[/]    {output_dir}\n"
            f"[white]Duration:[/]  {extraction_time:.1f}s\n"
            f"[white]API Calls:[/] {client.request_count:,}"
        )
        if report_path:
            body += f"\n[white]HTML Report:[/] {report_path}"
        console.print(Panel(
            body,
            title=f"[bold cyan]{TOOL_NAME}[/]",
            border_style="green",
        ))


if __name__ == "__main__":
    main()
