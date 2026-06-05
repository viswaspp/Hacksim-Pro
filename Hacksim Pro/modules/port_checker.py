"""
Tool 5: LIVE OSINT & Reconnaissance Toolkit
==============================================
Domain reconnaissance via live DNS lookups, WHOIS queries,
subdomain enumeration, HTTP header analysis, SSL certificate
inspection, and email header forensics. All queries are LIVE.
Kali Linux focused.
"""

import socket
import ssl
import subprocess
import json
import re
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
    run_with_spinner, load_session, DATA_DIR,
)


def _run_cmd(cmd, timeout=15):
    """Run a shell command safely."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return "", -1


def _dns_reconnaissance():
    """Comprehensive DNS reconnaissance for a domain (LIVE)."""
    console.print()
    domain = console.input("  [bold bright_yellow]Enter domain (e.g., example.com):[/bold bright_yellow] ").strip()

    if not domain:
        print_error("No domain provided.")
        return

    # Clean domain
    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]

    print_divider(f"DNS Reconnaissance: {domain}")

    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV"]

    tree = Tree(f"[bold bright_cyan]🌐 DNS Records for {domain}[/bold bright_cyan]")

    for rtype in record_types:
        # Try dig first (Kali), fallback to nslookup
        output, rc = _run_cmd(f"dig +short {domain} {rtype} 2>/dev/null")
        if not output:
            output, rc = _run_cmd(f"nslookup -type={rtype} {domain} 2>/dev/null | grep -v '#' | tail -5")

        branch = tree.add(f"[bold]{rtype}[/bold]")
        if output:
            for line in output.splitlines()[:5]:
                line = line.strip()
                if line:
                    if rtype == "A" or rtype == "AAAA":
                        branch.add(f"[bright_green]{line}[/bright_green]")
                    elif rtype == "MX":
                        branch.add(f"[bright_yellow]{line}[/bright_yellow]")
                    elif rtype == "NS":
                        branch.add(f"[bright_cyan]{line}[/bright_cyan]")
                    else:
                        branch.add(f"[dim]{line}[/dim]")
        else:
            branch.add("[dim]No records found[/dim]")

    console.print(tree)

    # Additional: Resolve IP and geolocate
    console.print()
    try:
        ip = socket.gethostbyname(domain)
        print_success(f"Resolved: {domain} → {ip}")

        # Geolocate the IP
        try:
            url = f"http://ip-api.com/json/{ip}?fields=country,city,isp,org,as"
            req = urllib.request.Request(url, headers={"User-Agent": "HackSimPro/2.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                geo = json.loads(resp.read().decode())
                print_info(f"  Location: {geo.get('city', '?')}, {geo.get('country', '?')}")
                print_info(f"  ISP: {geo.get('isp', '?')}")
                print_info(f"  ASN: {geo.get('as', '?')}")
        except Exception:
            pass
    except socket.gaierror:
        print_error(f"Cannot resolve {domain}")


def _whois_lookup():
    """WHOIS domain lookup (LIVE)."""
    console.print()
    domain = console.input("  [bold bright_yellow]Enter domain for WHOIS:[/bold bright_yellow] ").strip()

    if not domain:
        return

    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]

    print_divider(f"WHOIS Lookup: {domain}")

    output, rc = _run_cmd(f"whois {domain} 2>/dev/null | head -60")

    if output:
        # Parse key fields
        key_fields = ["Registrar:", "Creation Date:", "Registry Expiry Date:",
                      "Updated Date:", "Name Server:", "DNSSEC:", "Registrant",
                      "Admin", "Tech"]

        important_lines = []
        other_lines = []

        for line in output.splitlines():
            if any(f.lower() in line.lower() for f in key_fields):
                important_lines.append(line.strip())
            elif line.strip():
                other_lines.append(line.strip())

        if important_lines:
            info_grid = Table.grid(padding=(0, 2))
            info_grid.add_column(width=25)
            info_grid.add_column(width=50)

            for line in important_lines[:15]:
                if ":" in line:
                    key, val = line.split(":", 1)
                    info_grid.add_row(f"[bold]{key.strip()}[/bold]", val.strip())
                else:
                    info_grid.add_row("", line)

            console.print(Panel(info_grid, border_style="bright_cyan", box=box.DOUBLE_EDGE,
                                title=f"[bold]WHOIS: {domain}[/bold]"))
        else:
            console.print(Panel(output, border_style="dim cyan", box=box.ROUNDED))
    else:
        print_error("WHOIS lookup failed. Install whois: [bold]sudo apt install whois[/bold]")


def _ssl_certificate_inspector():
    """Inspect SSL/TLS certificate of a domain (LIVE)."""
    console.print()
    domain = console.input("  [bold bright_yellow]Enter domain (e.g., google.com):[/bold bright_yellow] ").strip()

    if not domain:
        return

    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    port = 443

    print_divider(f"SSL Certificate Inspection: {domain}")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        # Parse certificate
        subject = dict(x[0] for x in cert.get('subject', ()))
        issuer = dict(x[0] for x in cert.get('issuer', ()))
        not_before = cert.get('notBefore', 'Unknown')
        not_after = cert.get('notAfter', 'Unknown')
        sans = [entry[1] for entry in cert.get('subjectAltName', ())]

        info_grid = Table.grid(padding=(0, 3))
        info_grid.add_column(width=20)
        info_grid.add_column(width=50)

        info_grid.add_row("[bold]Domain[/bold]", f"[bright_cyan]{domain}[/bright_cyan]")
        info_grid.add_row("[bold]Subject CN[/bold]", subject.get('commonName', 'N/A'))
        info_grid.add_row("[bold]Organization[/bold]", subject.get('organizationName', 'N/A'))
        info_grid.add_row("[bold]Issuer[/bold]", issuer.get('organizationName', 'N/A'))
        info_grid.add_row("[bold]Issuer CN[/bold]", issuer.get('commonName', 'N/A'))
        info_grid.add_row("[bold]Valid From[/bold]", not_before)
        info_grid.add_row("[bold]Valid Until[/bold]", not_after)
        info_grid.add_row("[bold]TLS Version[/bold]", f"[bright_green]{version}[/bright_green]")
        info_grid.add_row("[bold]Cipher Suite[/bold]", f"{cipher[0] if cipher else 'Unknown'}")
        info_grid.add_row("[bold]Key Size[/bold]", f"{cipher[2] if cipher else '?'} bits")
        info_grid.add_row("[bold]Serial #[/bold]", f"[dim]{cert.get('serialNumber', 'N/A')}[/dim]")

        console.print(Panel(info_grid, border_style="bright_green", box=box.DOUBLE_EDGE,
                            title="[bold]🔒 SSL/TLS Certificate Details[/bold]"))

        # SANs
        if sans:
            console.print()
            print_divider("Subject Alternative Names (SANs)")
            for san in sans[:15]:
                console.print(f"  [bright_cyan]•[/bright_cyan] {san}")
            if len(sans) > 15:
                console.print(f"  [dim]... and {len(sans) - 15} more[/dim]")

        # Security assessment
        console.print()
        print_divider("Certificate Security Assessment")

        # Check expiry
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.utcnow()).days
            if days_left < 0:
                print_error(f"Certificate EXPIRED {abs(days_left)} days ago!")
            elif days_left < 30:
                print_warning(f"Certificate expires in {days_left} days!")
            else:
                print_success(f"Certificate valid for {days_left} more days")
        except ValueError:
            print_info("Cannot parse expiry date")

        # Check TLS version
        if version in ("TLSv1.3",):
            print_success(f"TLS version: {version} (latest)")
        elif version in ("TLSv1.2",):
            print_info(f"TLS version: {version} (acceptable)")
        else:
            print_warning(f"TLS version: {version} (outdated — upgrade recommended)")

    except ssl.SSLError as e:
        print_error(f"SSL error: {e}")
    except socket.timeout:
        print_error("Connection timed out.")
    except socket.gaierror:
        print_error(f"Cannot resolve domain: {domain}")
    except Exception as e:
        print_error(f"Error: {e}")


def _http_header_analysis():
    """Analyze HTTP security headers of a website (LIVE)."""
    console.print()
    url = console.input("  [bold bright_yellow]Enter URL (e.g., https://example.com):[/bold bright_yellow] ").strip()

    if not url:
        return

    if not url.startswith("http"):
        url = f"https://{url}"

    print_divider(f"HTTP Security Header Analysis: {url}")

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "HackSimPro/2.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            headers = dict(resp.headers)
            status = resp.status

        console.print(f"  [bold]Status:[/bold] [bright_green]{status}[/bright_green]")
        console.print()

        # Security headers to check
        SECURITY_HEADERS = {
            "Strict-Transport-Security": ("HSTS", "Enforces HTTPS connections"),
            "Content-Security-Policy": ("CSP", "Prevents XSS and injection attacks"),
            "X-Content-Type-Options": ("X-CTO", "Prevents MIME-type sniffing"),
            "X-Frame-Options": ("X-FO", "Prevents clickjacking"),
            "X-XSS-Protection": ("X-XSS", "Legacy XSS filter"),
            "Referrer-Policy": ("Referrer", "Controls referrer information"),
            "Permissions-Policy": ("Permissions", "Controls browser features"),
            "Cross-Origin-Opener-Policy": ("COOP", "Process isolation"),
            "Cross-Origin-Resource-Policy": ("CORP", "Resource access control"),
        }

        sec_table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                          title="[bold]Security Header Assessment[/bold]")
        sec_table.add_column("Header", width=30)
        sec_table.add_column("Status", width=10, justify="center")
        sec_table.add_column("Value", width=35, overflow="fold")

        score = 0
        total = len(SECURITY_HEADERS)

        for header, (short, desc) in SECURITY_HEADERS.items():
            value = None
            # Case-insensitive header lookup
            for k, v in headers.items():
                if k.lower() == header.lower():
                    value = v
                    break

            if value:
                score += 1
                sec_table.add_row(header, "[green]✔[/green]", f"[dim]{value[:40]}[/dim]")
            else:
                sec_table.add_row(header, "[red]✘[/red]", f"[dim]{desc}[/dim]")

        console.print(sec_table)

        # Score
        pct = score / total * 100
        color = "bright_green" if pct >= 70 else "yellow" if pct >= 40 else "bright_red"
        console.print(Panel(
            Align.center(Text(f"\n  Security Header Score: {score}/{total} ({pct:.0f}%)\n", style=f"bold {color}")),
            border_style=color, box=box.DOUBLE
        ))

        # Server info
        server = headers.get("Server") or headers.get("server")
        if server:
            console.print()
            print_warning(f"Server header exposed: [bold]{server}[/bold]")
            print_info("  → Consider hiding server version for security")

    except urllib.error.HTTPError as e:
        print_error(f"HTTP error: {e.code} {e.reason}")
    except urllib.error.URLError as e:
        print_error(f"Connection error: {e.reason}")
    except Exception as e:
        print_error(f"Error: {e}")


def _subdomain_enumeration():
    """Enumerate subdomains using certificate transparency logs (LIVE)."""
    console.print()
    domain = console.input("  [bold bright_yellow]Enter domain for subdomain enum:[/bold bright_yellow] ").strip()

    if not domain:
        return

    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]

    print_divider(f"Subdomain Enumeration: {domain}")
    print_info("Querying Certificate Transparency logs (crt.sh)...\n")

    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "HackSimPro/2.0"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode())

        # Extract unique subdomains
        subdomains = set()
        for entry in data:
            name = entry.get("name_value", "")
            for sub in name.split("\n"):
                sub = sub.strip().lower()
                if sub.endswith(domain) and "*" not in sub:
                    subdomains.add(sub)

        if not subdomains:
            print_info("No subdomains found in CT logs.")
            return

        sorted_subs = sorted(subdomains)
        console.print(f"  [bold]Found {len(sorted_subs)} unique subdomains[/bold]\n")

        table = Table(box=box.ROUNDED, border_style="bright_cyan",
                      title=f"[bold]Subdomains of {domain}[/bold]")
        table.add_column("#", width=5, justify="right", style="dim")
        table.add_column("Subdomain", width=45, style="bright_cyan")
        table.add_column("Resolved IP", width=18)

        for i, sub in enumerate(sorted_subs[:40], 1):
            try:
                ip = socket.gethostbyname(sub)
                table.add_row(str(i), sub, f"[green]{ip}[/green]")
            except socket.gaierror:
                table.add_row(str(i), sub, "[dim]Unresolvable[/dim]")

        console.print(table)

        if len(sorted_subs) > 40:
            print_info(f"  ... and {len(sorted_subs) - 40} more subdomains")

    except Exception as e:
        print_error(f"CT log query failed: {e}")
        print_info("Falling back to DNS brute force...")

        # Fallback: try common subdomains
        common = ["www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
                   "vpn", "remote", "blog", "shop", "store", "app", "portal"]
        found = []
        for sub in common:
            fqdn = f"{sub}.{domain}"
            try:
                ip = socket.gethostbyname(fqdn)
                found.append((fqdn, ip))
                print_success(f"  {fqdn} → {ip}")
            except socket.gaierror:
                pass

        if not found:
            print_info("No common subdomains resolved.")


def run():
    """Main entry point for OSINT Toolkit."""
    session = load_session()
    while True:
        print_module_banner("OSINT & RECONNAISSANCE TOOLKIT", icon="🕵️",
                            description="LIVE DNS recon • WHOIS • SSL inspect • HTTP headers • Subdomain enum")
        print_menu([
            "🌐  DNS Reconnaissance (Live)",
            "📋  WHOIS Domain Lookup (Live)",
            "🔒  SSL/TLS Certificate Inspector (Live)",
            "🔍  HTTP Security Header Analysis (Live)",
            "🗺️   Subdomain Enumeration (CT Logs — Live)",
        ], title="OSINT Toolkit Menu")
        choice = get_menu_choice(5)
        if choice == 0:
            break
        elif choice == 1:
            _dns_reconnaissance()
            add_xp(session, "osint", 15)
            check_achievement(session, "dns_recon", "DNS Recon", "Performed live DNS reconnaissance")
        elif choice == 2:
            _whois_lookup()
            add_xp(session, "osint", 15)
        elif choice == 3:
            _ssl_certificate_inspector()
            add_xp(session, "osint", 20)
            check_achievement(session, "ssl_inspector", "SSL Inspector", "Inspected a live SSL certificate")
        elif choice == 4:
            _http_header_analysis()
            add_xp(session, "osint", 20)
        elif choice == 5:
            _subdomain_enumeration()
            add_xp(session, "osint", 25)
            check_achievement(session, "subdomain_hunter", "Subdomain Hunter",
                              "Enumerated subdomains via CT logs")
        pause()
