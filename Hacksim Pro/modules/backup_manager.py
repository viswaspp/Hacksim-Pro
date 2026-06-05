"""
Tool 7: LIVE Threat Intelligence Aggregator
=============================================
Queries live threat feeds: AbuseIPDB reputation check, VirusTotal
hash lookup (API), OTX AlienVault pulse search, Shodan-style host
lookup, and IOC (Indicator of Compromise) management.
Kali Linux focused — requires internet for live feeds.
"""

import json
import os
import hashlib
from datetime import datetime
from pathlib import Path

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
    run_with_spinner, load_session, save_session, DATA_DIR,
)

IOC_DB_FILE = DATA_DIR / "ioc_database.json"


def _query_otx_ioc(ioc_type, indicator):
    """Query AlienVault OTX for threat intelligence (free, no API key needed for basic)."""
    try:
        if ioc_type == "ip":
            url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{indicator}/general"
        elif ioc_type == "domain":
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{indicator}/general"
        elif ioc_type == "hash":
            url = f"https://otx.alienvault.com/api/v1/indicators/file/{indicator}/general"
        else:
            return None

        req = urllib.request.Request(url, headers={
            "User-Agent": "HackSimPro/2.0",
            "Accept": "application/json",
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e)}


def _query_urlhaus(indicator):
    """Query URLhaus for malware URL data (LIVE, free)."""
    try:
        data = urllib.parse.urlencode({"host": indicator}).encode()
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data=data,
            headers={"User-Agent": "HackSimPro/2.0"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e)}


def _query_threatfox(ioc_value):
    """Query ThreatFox for IOC data (LIVE, free)."""
    try:
        payload = json.dumps({"query": "search_ioc", "search_term": ioc_value}).encode()
        req = urllib.request.Request(
            "https://threatfox-api.abuse.ch/api/v1/",
            data=payload,
            headers={"User-Agent": "HackSimPro/2.0", "Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e)}


def _ip_reputation_check():
    """Check IP reputation against multiple threat feeds."""
    console.print()
    ip = console.input("  [bold bright_yellow]Enter IP address to investigate:[/bold bright_yellow] ").strip()

    if not ip:
        return

    print_divider(f"Threat Intelligence: {ip}")

    results = {}

    # 1. AlienVault OTX
    print_info("Querying AlienVault OTX...")
    otx = run_with_spinner("Querying OTX...", _query_otx_ioc, "ip", ip)
    if otx and "error" not in otx:
        results["otx"] = otx
    elif otx and "error" in otx:
        results["otx_error"] = otx["error"]

    # 2. ThreatFox
    print_info("Querying ThreatFox...")
    tf = run_with_spinner("Querying ThreatFox...", _query_threatfox, ip)
    if tf and "error" not in tf:
        results["threatfox"] = tf

    # 3. URLhaus
    print_info("Querying URLhaus...")
    uh = run_with_spinner("Querying URLhaus...", _query_urlhaus, ip)
    if uh and "error" not in uh:
        results["urlhaus"] = uh

    # 4. Geolocation
    try:
        geo_url = f"http://ip-api.com/json/{ip}?fields=country,city,isp,org,as,query"
        req = urllib.request.Request(geo_url, headers={"User-Agent": "HackSimPro/2.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            results["geo"] = json.loads(resp.read().decode())
    except Exception:
        results["geo"] = {}

    # Display comprehensive results
    info_grid = Table.grid(padding=(0, 3))
    info_grid.add_column(width=18)
    info_grid.add_column(width=50)

    info_grid.add_row("[bold]IP Address[/bold]", f"[bright_cyan]{ip}[/bright_cyan]")

    geo = results.get("geo", {})
    info_grid.add_row("[bold]Country[/bold]", geo.get("country", "Unknown"))
    info_grid.add_row("[bold]City[/bold]", geo.get("city", "Unknown"))
    info_grid.add_row("[bold]ISP[/bold]", geo.get("isp", "Unknown"))
    info_grid.add_row("[bold]ASN[/bold]", geo.get("as", "Unknown"))

    # OTX data
    otx = results.get("otx", {})
    if otx:
        pulse_count = otx.get("pulse_info", {}).get("count", 0)
        reputation = otx.get("reputation", 0)
        info_grid.add_row("[bold]OTX Pulses[/bold]",
                          f"[{'bright_red' if pulse_count > 0 else 'green'}]{pulse_count} threat pulses[/{'bright_red' if pulse_count > 0 else 'green'}]")
        info_grid.add_row("[bold]OTX Reputation[/bold]", str(reputation))

    # ThreatFox data
    tf = results.get("threatfox", {})
    if tf:
        tf_status = tf.get("query_status", "unknown")
        tf_data = tf.get("data", [])
        if tf_data and isinstance(tf_data, list):
            info_grid.add_row("[bold]ThreatFox[/bold]", f"[bright_red]{len(tf_data)} IOC matches![/bright_red]")
        else:
            info_grid.add_row("[bold]ThreatFox[/bold]", "[green]Clean[/green]")

    # URLhaus
    uh = results.get("urlhaus", {})
    if uh:
        uh_status = uh.get("query_status", "unknown")
        urls_count = uh.get("url_count", 0) if isinstance(uh.get("url_count"), int) else 0
        if urls_count > 0:
            info_grid.add_row("[bold]URLhaus[/bold]", f"[bright_red]{urls_count} malware URLs![/bright_red]")
        else:
            info_grid.add_row("[bold]URLhaus[/bold]", "[green]No malware URLs[/green]")

    console.print(Panel(info_grid, border_style="bright_cyan", box=box.DOUBLE_EDGE,
                        title="[bold]🕵️ IP Threat Intelligence Report[/bold]"))

    # OTX pulse details
    if otx and otx.get("pulse_info", {}).get("pulses"):
        console.print()
        print_divider("Threat Pulses (AlienVault OTX)")
        pulse_table = Table(box=box.ROUNDED, border_style="dim cyan")
        pulse_table.add_column("Pulse Name", width=35, overflow="fold")
        pulse_table.add_column("Created", width=12)
        pulse_table.add_column("Tags", width=25, overflow="fold")

        for pulse in otx["pulse_info"]["pulses"][:10]:
            tags = ", ".join(pulse.get("tags", [])[:3])
            pulse_table.add_row(
                pulse.get("name", "?")[:35],
                pulse.get("created", "?")[:10],
                f"[dim]{tags}[/dim]"
            )
        console.print(pulse_table)

    # Threat level assessment
    console.print()
    threat_score = 0
    if otx and otx.get("pulse_info", {}).get("count", 0) > 0:
        threat_score += 30
    if tf and tf.get("data"):
        threat_score += 40
    if uh and isinstance(uh.get("url_count"), int) and uh["url_count"] > 0:
        threat_score += 30

    if threat_score >= 60:
        level, color = "HIGH RISK", "bright_red"
    elif threat_score >= 30:
        level, color = "SUSPICIOUS", "yellow"
    else:
        level, color = "CLEAN", "bright_green"

    console.print(Panel(
        Align.center(Text(f"\n  Threat Level: {level} (Score: {threat_score}/100)\n", style=f"bold {color}")),
        border_style=color, box=box.DOUBLE
    ))


def _domain_threat_check():
    """Check domain reputation against threat feeds."""
    console.print()
    domain = console.input("  [bold bright_yellow]Enter domain to investigate:[/bold bright_yellow] ").strip()
    if not domain:
        return

    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]

    print_divider(f"Domain Threat Intelligence: {domain}")

    # OTX
    otx = run_with_spinner("Querying OTX...", _query_otx_ioc, "domain", domain)

    # URLhaus
    uh = run_with_spinner("Querying URLhaus...", _query_urlhaus, domain)

    # ThreatFox
    tf = run_with_spinner("Querying ThreatFox...", _query_threatfox, domain)

    info_grid = Table.grid(padding=(0, 3))
    info_grid.add_column(width=18)
    info_grid.add_column(width=50)
    info_grid.add_row("[bold]Domain[/bold]", f"[bright_cyan]{domain}[/bright_cyan]")

    if otx and "error" not in otx:
        pulses = otx.get("pulse_info", {}).get("count", 0)
        info_grid.add_row("[bold]OTX Pulses[/bold]",
                          f"[{'red' if pulses > 0 else 'green'}]{pulses}[/{'red' if pulses > 0 else 'green'}]")

    if uh and "error" not in uh:
        urls = uh.get("url_count", 0) if isinstance(uh.get("url_count"), int) else 0
        info_grid.add_row("[bold]URLhaus[/bold]",
                          f"[{'red' if urls > 0 else 'green'}]{urls} malware URLs[/{'red' if urls > 0 else 'green'}]")

    if tf and "error" not in tf:
        matches = len(tf.get("data", []) or [])
        info_grid.add_row("[bold]ThreatFox[/bold]",
                          f"[{'red' if matches > 0 else 'green'}]{matches} IOC matches[/{'red' if matches > 0 else 'green'}]")

    console.print(Panel(info_grid, border_style="bright_cyan", box=box.DOUBLE_EDGE,
                        title="[bold]🌐 Domain Threat Report[/bold]"))


def _hash_reputation_check():
    """Check file hash against threat intelligence feeds."""
    console.print()
    print_menu(["Enter a hash directly", "Hash a file from disk"], title="Hash Input Method")
    method = get_menu_choice(2)
    if method == 0:
        return

    file_hash = ""
    if method == 1:
        file_hash = console.input("  [bold bright_yellow]Enter file hash (MD5/SHA1/SHA256):[/bold bright_yellow] ").strip()
    elif method == 2:
        filepath = console.input("  [bold bright_yellow]Enter file path:[/bold bright_yellow] ").strip()
        if not os.path.isfile(filepath):
            print_error("File not found.")
            return
        # Compute hashes
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)

        file_hash = sha256.hexdigest()
        print_info(f"MD5:    {md5.hexdigest()}")
        print_info(f"SHA1:   {sha1.hexdigest()}")
        print_info(f"SHA256: {sha256.hexdigest()}")
        console.print()

    if not file_hash:
        return

    print_divider(f"Hash Reputation Check: {file_hash[:32]}...")

    # Query OTX
    otx = run_with_spinner("Querying OTX for hash...", _query_otx_ioc, "hash", file_hash)

    # Query ThreatFox
    tf = run_with_spinner("Querying ThreatFox...", _query_threatfox, file_hash)

    # Display results
    info_grid = Table.grid(padding=(0, 3))
    info_grid.add_column(width=18)
    info_grid.add_column(width=50)
    info_grid.add_row("[bold]Hash[/bold]", f"[dim]{file_hash}[/dim]")

    if otx and "error" not in otx:
        pulses = otx.get("pulse_info", {}).get("count", 0)
        info_grid.add_row("[bold]OTX Pulses[/bold]",
                          f"[{'bright_red' if pulses > 0 else 'green'}]{pulses} matches[/{'bright_red' if pulses > 0 else 'green'}]")

    if tf and "error" not in tf:
        matches = len(tf.get("data", []) or [])
        if matches > 0:
            malware_name = tf["data"][0].get("malware_printable", "Unknown") if tf["data"] else "Unknown"
            info_grid.add_row("[bold]ThreatFox[/bold]", f"[bright_red]MALWARE: {malware_name}[/bright_red]")
        else:
            info_grid.add_row("[bold]ThreatFox[/bold]", "[green]Clean[/green]")

    console.print(Panel(info_grid, border_style="bright_cyan", box=box.DOUBLE_EDGE,
                        title="[bold]🔬 Hash Reputation Report[/bold]"))


def _ioc_manager():
    """Manage local IOC (Indicator of Compromise) database."""
    print_divider("IOC Database Manager")

    # Load IOC database
    if IOC_DB_FILE.exists():
        try:
            ioc_db = json.loads(IOC_DB_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            ioc_db = {"iocs": []}
    else:
        ioc_db = {"iocs": []}

    print_menu([
        "📋  View IOC Database",
        "➕  Add IOC",
        "🔍  Search IOCs",
        "🗑️   Clear Database",
    ], title="IOC Manager")
    choice = get_menu_choice(4)

    if choice == 0:
        return

    elif choice == 1:
        iocs = ioc_db.get("iocs", [])
        if not iocs:
            print_info("IOC database is empty.")
            return

        table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                      title=f"[bold]IOC Database ({len(iocs)} entries)[/bold]")
        table.add_column("#", width=4, justify="right")
        table.add_column("Type", width=10)
        table.add_column("Indicator", width=40, overflow="fold")
        table.add_column("Description", width=25)
        table.add_column("Added", width=12)

        for i, ioc in enumerate(iocs, 1):
            table.add_row(str(i), ioc.get("type", "?"),
                          ioc.get("value", "?"),
                          ioc.get("description", ""),
                          ioc.get("added", "?")[:10])
        console.print(table)

    elif choice == 2:
        ioc_type = console.input("  [bold]IOC Type (ip/domain/hash/url):[/bold] ").strip()
        ioc_value = console.input("  [bold]IOC Value:[/bold] ").strip()
        ioc_desc = console.input("  [bold]Description:[/bold] ").strip()

        ioc_db["iocs"].append({
            "type": ioc_type,
            "value": ioc_value,
            "description": ioc_desc,
            "added": datetime.now().isoformat(),
        })
        DATA_DIR.mkdir(exist_ok=True)
        IOC_DB_FILE.write_text(json.dumps(ioc_db, indent=2), encoding="utf-8")
        print_success(f"IOC added: {ioc_type} — {ioc_value}")

    elif choice == 3:
        query = console.input("  [bold]Search query:[/bold] ").strip().lower()
        matches = [i for i in ioc_db["iocs"] if query in i.get("value", "").lower()
                   or query in i.get("description", "").lower()]
        if matches:
            for m in matches:
                console.print(f"  [{m['type']}] {m['value']} — {m.get('description', '')}")
        else:
            print_info("No matches found.")

    elif choice == 4:
        from rich.prompt import Confirm
        if Confirm.ask("  [bold red]Clear all IOCs?[/bold red]", default=False):
            ioc_db["iocs"] = []
            IOC_DB_FILE.write_text(json.dumps(ioc_db, indent=2), encoding="utf-8")
            print_success("IOC database cleared.")


def run():
    """Main entry point for Threat Intelligence Aggregator."""
    session = load_session()
    while True:
        print_module_banner("THREAT INTELLIGENCE AGGREGATOR", icon="🕵️",
                            description="LIVE feeds • OTX • ThreatFox • URLhaus • IOC management")
        print_menu([
            "🌐  IP Reputation Check (Multi-feed, Live)",
            "🔗  Domain Threat Check (Live)",
            "🔬  File Hash Reputation Check (Live)",
            "📋  IOC Database Manager",
        ], title="Threat Intel Menu")
        choice = get_menu_choice(4)
        if choice == 0:
            break
        elif choice == 1:
            _ip_reputation_check()
            add_xp(session, "threat_intel", 25)
            check_achievement(session, "threat_analyst", "Threat Analyst",
                              "Queried live threat intelligence feeds")
        elif choice == 2:
            _domain_threat_check()
            add_xp(session, "threat_intel", 20)
        elif choice == 3:
            _hash_reputation_check()
            add_xp(session, "threat_intel", 20)
        elif choice == 4:
            _ioc_manager()
            add_xp(session, "threat_intel", 10)
        pause()
