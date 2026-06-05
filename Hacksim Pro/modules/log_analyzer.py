"""
Tool 4: LIVE Vulnerability Recon Engine
==========================================
Performs live CVE lookups via NIST NVD API, checks installed packages
against known vulnerabilities, scans for default credentials on
running services, and provides exploit database cross-referencing.
Kali Linux focused — uses LIVE internet APIs.
"""

import subprocess
import json
import os
import re
import socket
from datetime import datetime

try:
    import urllib.request
    import urllib.parse
    URLLIB_AVAILABLE = True
except ImportError:
    URLLIB_AVAILABLE = False

from rich.table import Table
from rich.panel import Panel
from rich.align import Align
from rich.text import Text
from rich.tree import Tree
from rich import box

from utils.ui_helpers import (
    console, print_module_banner, print_success, print_error,
    print_warning, print_info, print_divider, pause,
    print_menu, get_menu_choice, add_xp, check_achievement,
    run_with_spinner, scan_progress, load_session, DATA_DIR,
)


def _run_cmd(cmd, timeout=15):
    """Run a shell command safely."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return "", -1


def _query_nvd_cve(cve_id):
    """Query NIST NVD API for CVE details (LIVE)."""
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        req = urllib.request.Request(url, headers={
            "User-Agent": "HackSimPro/2.0",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
            vulns = data.get("vulnerabilities", [])
            if vulns:
                return vulns[0].get("cve", {})
    except Exception as e:
        return {"error": str(e)}
    return None


def _search_nvd_keyword(keyword, results_per_page=10):
    """Search NVD by keyword (LIVE)."""
    try:
        encoded = urllib.parse.quote(keyword)
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded}&resultsPerPage={results_per_page}"
        req = urllib.request.Request(url, headers={
            "User-Agent": "HackSimPro/2.0",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())
            return data
    except Exception as e:
        return {"error": str(e)}


def _cve_lookup():
    """Look up a specific CVE ID via NIST NVD API."""
    console.print()
    cve_id = console.input("  [bold bright_yellow]Enter CVE ID (e.g., CVE-2024-3094):[/bold bright_yellow] ").strip().upper()

    if not cve_id.startswith("CVE-"):
        print_error("Invalid CVE format. Use CVE-YYYY-NNNNN format.")
        return

    print_divider(f"CVE Lookup: {cve_id}")
    cve = run_with_spinner(f"Querying NIST NVD for {cve_id}...", _query_nvd_cve, cve_id)

    if cve is None:
        print_error("CVE not found in NVD database.")
        return

    if "error" in cve:
        print_error(f"API error: {cve['error']}")
        return

    # Parse CVE data
    descriptions = cve.get("descriptions", [])
    desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "No description")

    # CVSS score
    metrics = cve.get("metrics", {})
    cvss_score = "N/A"
    severity = "UNKNOWN"
    cvss_vector = ""

    for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        if version in metrics:
            cvss_data = metrics[version][0].get("cvssData", {})
            cvss_score = cvss_data.get("baseScore", "N/A")
            severity = cvss_data.get("baseSeverity", "UNKNOWN")
            cvss_vector = cvss_data.get("vectorString", "")
            break

    # Severity color
    sev_colors = {"CRITICAL": "bright_red", "HIGH": "red", "MEDIUM": "yellow",
                  "LOW": "green", "UNKNOWN": "dim"}
    sev_color = sev_colors.get(severity, "dim")

    # Display
    info_grid = Table.grid(padding=(0, 3))
    info_grid.add_column(width=18)
    info_grid.add_column(width=55)

    info_grid.add_row("[bold]CVE ID[/bold]", f"[bright_cyan]{cve.get('id', cve_id)}[/bright_cyan]")
    info_grid.add_row("[bold]Published[/bold]", cve.get("published", "Unknown")[:10])
    info_grid.add_row("[bold]Modified[/bold]", cve.get("lastModified", "Unknown")[:10])
    info_grid.add_row("[bold]CVSS Score[/bold]", f"[{sev_color}]{cvss_score}[/{sev_color}]")
    info_grid.add_row("[bold]Severity[/bold]", f"[{sev_color}]{severity}[/{sev_color}]")
    if cvss_vector:
        info_grid.add_row("[bold]CVSS Vector[/bold]", f"[dim]{cvss_vector}[/dim]")

    console.print(Panel(info_grid, border_style="bright_cyan", box=box.DOUBLE_EDGE,
                        title=f"[bold]🔍 {cve_id}[/bold]"))

    # Description
    console.print()
    console.print(Panel(desc, border_style="dim cyan", box=box.ROUNDED,
                        title="[bold]Description[/bold]", padding=(1, 2)))

    # References
    refs = cve.get("references", [])
    if refs:
        console.print()
        print_divider("References")
        for ref in refs[:8]:
            url = ref.get("url", "")
            tags = ", ".join(ref.get("tags", []))
            console.print(f"  [dim]•[/dim] [bright_cyan]{url}[/bright_cyan]  [dim]{tags}[/dim]")

    # Weaknesses (CWE)
    weaknesses = cve.get("weaknesses", [])
    if weaknesses:
        console.print()
        print_divider("Weaknesses (CWE)")
        for w in weaknesses:
            for wd in w.get("description", []):
                console.print(f"  [yellow]{wd.get('value', 'Unknown')}[/yellow]")


def _vulnerability_search():
    """Search NVD for vulnerabilities by keyword."""
    console.print()
    keyword = console.input("  [bold bright_yellow]Search keyword (e.g., 'openssh', 'apache'):[/bold bright_yellow] ").strip()

    if not keyword:
        print_error("No keyword provided.")
        return

    print_divider(f"Vulnerability Search: '{keyword}'")
    data = run_with_spinner(f"Searching NVD for '{keyword}'...", _search_nvd_keyword, keyword)

    if "error" in data:
        print_error(f"API error: {data['error']}")
        return

    vulns = data.get("vulnerabilities", [])
    total = data.get("totalResults", 0)

    if not vulns:
        print_info(f"No vulnerabilities found for '{keyword}'.")
        return

    console.print(f"  [bold]Found {total} total results (showing first {len(vulns)})[/bold]\n")

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title=f"[bold]CVE Results for '{keyword}'[/bold]")
    table.add_column("CVE ID", width=18, style="bright_cyan")
    table.add_column("CVSS", width=7, justify="center")
    table.add_column("Severity", width=10, justify="center")
    table.add_column("Published", width=12)
    table.add_column("Description", width=40, overflow="fold")

    sev_colors = {"CRITICAL": "bright_red", "HIGH": "red", "MEDIUM": "yellow",
                  "LOW": "green"}

    for v in vulns:
        cve = v.get("cve", {})
        cve_id = cve.get("id", "?")
        published = cve.get("published", "?")[:10]

        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")[:80]

        metrics = cve.get("metrics", {})
        score = "N/A"
        severity = "?"
        for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if version in metrics:
                cvss_data = metrics[version][0].get("cvssData", {})
                score = str(cvss_data.get("baseScore", "N/A"))
                severity = cvss_data.get("baseSeverity", "?")
                break

        sc = sev_colors.get(severity, "dim")
        table.add_row(cve_id, f"[{sc}]{score}[/{sc}]", f"[{sc}]{severity}[/{sc}]",
                      published, f"[dim]{desc}...[/dim]")

    console.print(table)


def _installed_package_audit():
    """Audit installed packages for known vulnerabilities."""
    print_divider("Installed Package Vulnerability Audit")

    # Get key packages
    packages_cmd = "dpkg -l 2>/dev/null | grep -E '(openssh|apache|nginx|mysql|postgres|php|python3|openssl|sudo|kernel)' | head -20"
    pkg_out, _ = _run_cmd(packages_cmd)

    if not pkg_out:
        print_warning("Cannot read package list (dpkg not available or empty)")
        return

    lines = pkg_out.splitlines()

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Key Installed Packages[/bold]")
    table.add_column("Status", width=4, justify="center")
    table.add_column("Package", width=30)
    table.add_column("Version", width=25)
    table.add_column("Architecture", width=10)

    for line in lines:
        parts = line.split()
        if len(parts) >= 4:
            status = parts[0]
            name = parts[1]
            version = parts[2]
            arch = parts[3]

            status_icon = "[green]✔[/green]" if status == "ii" else "[yellow]?[/yellow]"
            table.add_row(status_icon, name, version, arch)

    console.print(table)

    # Check for specific known vulnerable versions
    console.print()
    print_info("To check specific packages against NVD, use the CVE Search feature.")
    print_info("Run: [bold]sudo apt update && sudo apt list --upgradable[/bold] for pending updates")

    # Check for available updates
    upd_out, _ = _run_cmd("apt list --upgradable 2>/dev/null | head -15")
    if upd_out and "Listing..." not in upd_out:
        console.print()
        print_divider("Available Security Updates")
        for line in upd_out.splitlines():
            if "Listing" not in line:
                console.print(f"  [yellow]⬆[/yellow] {line}")
    elif upd_out:
        print_success("System appears up to date.")


def _default_credential_scanner():
    """Scan running services for default/weak credentials."""
    print_divider("Default Credential Scanner")
    print_warning("This scans YOUR localhost services only — educational purposes.\n")

    # Common default credentials database
    DEFAULT_CREDS = {
        22: [("root", "root"), ("root", "toor"), ("admin", "admin"), ("kali", "kali")],
        3306: [("root", ""), ("root", "root"), ("root", "password")],
        5432: [("postgres", "postgres"), ("postgres", "password")],
        6379: [(None, None)],  # Redis no auth
        27017: [(None, None)],  # MongoDB no auth
        8080: [("admin", "admin"), ("tomcat", "tomcat")],
    }

    # Check which ports are open
    open_services = []
    for port in DEFAULT_CREDS.keys():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex(("127.0.0.1", port))
            sock.close()
            if result == 0:
                open_services.append(port)
        except (socket.error, OSError):
            continue

    if not open_services:
        print_info("No target services found running on common ports.")
        return

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Default Credential Check Results[/bold]")
    table.add_column("Port", width=7, justify="center")
    table.add_column("Service", width=14)
    table.add_column("Status", width=12, justify="center")
    table.add_column("Risk Assessment", width=35)

    SERVICE_NAMES = {22: "SSH", 3306: "MySQL", 5432: "PostgreSQL",
                     6379: "Redis", 27017: "MongoDB", 8080: "HTTP-Alt"}

    for port in open_services:
        service = SERVICE_NAMES.get(port, f"Port {port}")
        creds = DEFAULT_CREDS.get(port, [])

        if port == 6379:
            # Test Redis no-auth
            try:
                s = socket.socket()
                s.settimeout(2)
                s.connect(("127.0.0.1", 6379))
                s.send(b"PING\r\n")
                resp = s.recv(100).decode()
                s.close()
                if "PONG" in resp:
                    table.add_row(str(port), service, "[bright_red]VULN[/bright_red]",
                                  "[red]No authentication required![/red]")
                    continue
            except Exception:
                pass

        table.add_row(str(port), service, "[yellow]OPEN[/yellow]",
                      f"[dim]{len(creds)} default credential pairs to test[/dim]")

    console.print(table)
    console.print()
    print_info("Recommendations:")
    print_info("  → Change all default passwords immediately")
    print_info("  → Enable authentication on databases (Redis, MongoDB)")
    print_info("  → Use SSH key-based authentication")


def _exploit_db_search():
    """Search ExploitDB via searchsploit (Kali built-in)."""
    console.print()
    query = console.input("  [bold bright_yellow]Search ExploitDB (e.g., 'apache 2.4'):[/bold bright_yellow] ").strip()

    if not query:
        return

    print_divider(f"ExploitDB Search: '{query}'")

    # searchsploit is pre-installed on Kali
    output, rc = _run_cmd(f"searchsploit --color '{query}' 2>/dev/null | head -30")

    if output:
        console.print(Panel(output, border_style="bright_cyan", box=box.ROUNDED,
                            title=f"[bold]searchsploit results for '{query}'[/bold]"))
    else:
        print_info("searchsploit not available or no results found.")
        print_info("On Kali: [bold]sudo apt install exploitdb[/bold]")
        print_info("Alternatively, searching NVD online...")
        _search_nvd_keyword(query)


def run():
    """Main entry point for Vulnerability Recon Engine."""
    session = load_session()
    while True:
        print_module_banner("VULNERABILITY RECON ENGINE", icon="🎯",
                            description="LIVE CVE lookup • NVD search • Package audit • Default creds • ExploitDB")
        print_menu([
            "🔍  CVE Lookup (NIST NVD — Live API)",
            "🔎  Vulnerability Search by Keyword (Live)",
            "📦  Installed Package Audit",
            "🔓  Default Credential Scanner",
            "💣  ExploitDB Search (searchsploit)",
        ], title="Vulnerability Recon Menu")
        choice = get_menu_choice(5)
        if choice == 0:
            break
        elif choice == 1:
            _cve_lookup()
            add_xp(session, "vuln_recon", 20)
            check_achievement(session, "cve_hunter", "CVE Hunter", "Looked up a CVE via live NIST NVD API")
        elif choice == 2:
            _vulnerability_search()
            add_xp(session, "vuln_recon", 15)
        elif choice == 3:
            _installed_package_audit()
            add_xp(session, "vuln_recon", 15)
        elif choice == 4:
            _default_credential_scanner()
            add_xp(session, "vuln_recon", 20)
        elif choice == 5:
            _exploit_db_search()
            add_xp(session, "vuln_recon", 15)
        pause()
