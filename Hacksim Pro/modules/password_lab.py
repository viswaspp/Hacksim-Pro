"""
Tool 2: LIVE Network Threat Radar
====================================
Real-time network connection monitoring, live traffic analysis,
DNS query sniffer, ARP table anomaly detection, and connection
geolocation via live API lookups. Kali Linux focused.
"""

import socket
import subprocess
import time
import json
from collections import Counter, defaultdict
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

try:
    import urllib.request
    URLLIB_AVAILABLE = True
except ImportError:
    URLLIB_AVAILABLE = False

from rich.table import Table
from rich.panel import Panel
from rich.align import Align
from rich.text import Text
from rich.tree import Tree
from rich.live import Live
from rich import box

from utils.ui_helpers import (
    console, print_module_banner, print_success, print_error,
    print_warning, print_info, print_divider, pause,
    print_menu, get_menu_choice, add_xp, check_achievement,
    run_with_spinner, scan_progress, load_session, DATA_DIR,
)


def _run_cmd(cmd, timeout=10):
    """Run a shell command and return output."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return "", -1


def _geolocate_ip(ip):
    """Lookup IP geolocation via free API (ip-api.com)."""
    if ip.startswith("127.") or ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
        return {"country": "Local Network", "city": "—", "isp": "Private", "org": "—", "as": "—"}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=country,city,isp,org,as,query"
        req = urllib.request.Request(url, headers={"User-Agent": "HackSimPro/2.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())
    except Exception:
        return {"country": "Unknown", "city": "?", "isp": "?", "org": "?"}


def _live_connection_monitor():
    """Live network connection monitoring with threat classification."""
    if not PSUTIL_AVAILABLE:
        print_error("psutil required: pip install psutil")
        return

    print_info("Starting LIVE connection monitor... Press [bold]Ctrl+C[/bold] to stop.\n")

    SUSPICIOUS_PORTS = {4444, 5555, 1337, 31337, 6667, 6697, 9001, 8888}
    known_ips = {}  # Cache geo lookups

    try:
        with Live(console=console, refresh_per_second=1, screen=False) as live:
            while True:
                conns = psutil.net_connections(kind="inet")

                conn_table = Table(
                    box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                    title=f"[bold]⟐ Live Network Connections ⟐[/bold]  [dim]{datetime.now().strftime('%H:%M:%S')}[/dim]"
                )
                conn_table.add_column("Proto", width=6, justify="center")
                conn_table.add_column("Local", width=22)
                conn_table.add_column("Remote", width=22)
                conn_table.add_column("Status", width=14, justify="center")
                conn_table.add_column("PID", width=7, justify="right")
                conn_table.add_column("Process", width=14)
                conn_table.add_column("Risk", width=10, justify="center")

                shown = 0
                for c in conns:
                    if shown >= 25:
                        break
                    if c.status == "NONE" and not c.raddr:
                        continue

                    local = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "—"
                    remote = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "—"

                    # Risk assessment
                    risk = "[green]Low[/green]"
                    if c.raddr:
                        if c.raddr.port in SUSPICIOUS_PORTS:
                            risk = "[bright_red]HIGH[/bright_red]"
                        elif c.raddr.port in {80, 443, 53}:
                            risk = "[green]Low[/green]"
                        elif c.status == "ESTABLISHED" and c.raddr.port > 1024:
                            risk = "[yellow]Med[/yellow]"

                    # Get process name
                    proc_name = "—"
                    if c.pid:
                        try:
                            proc_name = psutil.Process(c.pid).name()[:12]
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            proc_name = "?"

                    status_color = {
                        "ESTABLISHED": "bright_green",
                        "LISTEN": "bright_cyan",
                        "TIME_WAIT": "dim",
                        "CLOSE_WAIT": "yellow",
                        "SYN_SENT": "bright_yellow",
                    }.get(c.status, "white")

                    proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"

                    conn_table.add_row(
                        proto, local, remote,
                        f"[{status_color}]{c.status}[/{status_color}]",
                        str(c.pid or "—"), proc_name, risk
                    )
                    shown += 1

                # Stats
                stats = Counter(c.status for c in conns if c.status)
                stat_line = " │ ".join(f"{k}: {v}" for k, v in stats.most_common(5))

                layout = Table.grid()
                layout.add_column()
                layout.add_row(conn_table)
                layout.add_row(Panel(f"[dim]{stat_line}  │  Total: {len(conns)}[/dim]",
                                     border_style="dim cyan", box=box.HORIZONTALS))
                live.update(layout)
                time.sleep(1)

    except KeyboardInterrupt:
        console.print()
        print_info("Connection monitor stopped.")


def _ip_geolocation_lookup():
    """Look up IP geolocation and threat info via live API."""
    console.print()
    ip = console.input("  [bold bright_yellow]Enter IP address to investigate:[/bold bright_yellow] ").strip()

    if not ip:
        print_error("No IP provided.")
        return

    print_divider(f"IP Intelligence: {ip}")

    geo = run_with_spinner(f"Querying live geolocation API for {ip}...", _geolocate_ip, ip)

    info_grid = Table.grid(padding=(0, 3))
    info_grid.add_column(width=18)
    info_grid.add_column(width=45)

    info_grid.add_row("[bold]IP Address[/bold]", f"[bright_cyan]{ip}[/bright_cyan]")
    info_grid.add_row("[bold]Country[/bold]", geo.get("country", "Unknown"))
    info_grid.add_row("[bold]City[/bold]", geo.get("city", "Unknown"))
    info_grid.add_row("[bold]ISP[/bold]", geo.get("isp", "Unknown"))
    info_grid.add_row("[bold]Organization[/bold]", geo.get("org", "Unknown"))
    info_grid.add_row("[bold]AS Number[/bold]", geo.get("as", "Unknown"))

    # Reverse DNS
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        hostname = "No reverse DNS"
    info_grid.add_row("[bold]Reverse DNS[/bold]", hostname)

    # Port scan target
    console.print(Panel(info_grid, border_style="bright_cyan", box=box.DOUBLE_EDGE,
                        title="[bold]🌐 IP Intelligence Report[/bold]"))

    # Check if IP appears in our connections
    if PSUTIL_AVAILABLE:
        conns = psutil.net_connections(kind="inet")
        matching = [c for c in conns if c.raddr and c.raddr.ip == ip]
        if matching:
            console.print()
            print_warning(f"This IP has {len(matching)} active connection(s) to your system!")
            for c in matching[:5]:
                print_info(f"  Port {c.raddr.port} — Status: {c.status}")


def _arp_anomaly_detector():
    """Detect ARP spoofing and anomalies in the ARP table."""
    print_divider("ARP Table Anomaly Detector")

    arp_out, rc = _run_cmd("arp -an 2>/dev/null || arp -a 2>/dev/null")
    if not arp_out:
        # Try ip neigh for newer systems
        arp_out, _ = _run_cmd("ip neigh show 2>/dev/null")

    if not arp_out:
        print_error("Cannot read ARP table. Try running with sudo.")
        return

    lines = arp_out.strip().splitlines()
    mac_to_ips = defaultdict(list)
    entries = []

    for line in lines:
        parts = line.split()
        ip_addr = None
        mac_addr = None

        for p in parts:
            if '.' in p and p.replace('.', '').replace('(', '').replace(')', '').isdigit():
                ip_addr = p.strip('()')
            if ':' in p and len(p) == 17:
                mac_addr = p.lower()

        if ip_addr and mac_addr and mac_addr != "00:00:00:00:00:00":
            entries.append((ip_addr, mac_addr))
            mac_to_ips[mac_addr].append(ip_addr)

    # Display ARP table
    arp_table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                      title="[bold]ARP Table[/bold]")
    arp_table.add_column("IP Address", width=18)
    arp_table.add_column("MAC Address", width=20)
    arp_table.add_column("Status", width=15, justify="center")

    for ip, mac in entries:
        # Check for anomalies
        if len(mac_to_ips[mac]) > 1:
            status = "[bright_red]⚠ DUPLICATE MAC[/bright_red]"
        elif mac.startswith("ff:ff:ff"):
            status = "[yellow]Broadcast[/yellow]"
        else:
            status = "[green]Normal[/green]"
        arp_table.add_row(ip, mac, status)

    console.print(arp_table)

    # Check for ARP spoofing indicators
    duplicates = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}
    if duplicates:
        console.print()
        print_error("⚠  ARP SPOOFING DETECTED!  ⚠")
        for mac, ips in duplicates.items():
            print_error(f"  MAC {mac} is associated with multiple IPs: {', '.join(ips)}")
        print_warning("This could indicate a Man-in-the-Middle attack!")
        print_info("  → Run 'arpwatch' to monitor ARP changes")
        print_info("  → Use static ARP entries for critical hosts")
    else:
        print_success(f"ARP table clean — {len(entries)} entries, no anomalies detected. ✔")


def _dns_leak_test():
    """Test for DNS leaks by resolving through different paths."""
    print_divider("DNS Leak & Privacy Test")

    # Check current DNS servers
    resolv_out, _ = _run_cmd("cat /etc/resolv.conf 2>/dev/null | grep nameserver")
    if resolv_out:
        print_info("Configured DNS Servers:")
        for line in resolv_out.splitlines():
            server = line.split()[-1] if line.split() else "?"
            geo = _geolocate_ip(server)
            console.print(f"    [bright_cyan]{server}[/bright_cyan]  "
                          f"[dim]({geo.get('country', '?')} — {geo.get('isp', '?')})[/dim]")
    else:
        print_warning("Cannot read /etc/resolv.conf")

    console.print()

    # Test DNS resolution from multiple providers
    test_domains = ["whoami.akamai.net", "myip.opendns.com", "resolver1.opendns.com"]
    print_info("Testing DNS resolution paths...")
    console.print()

    for domain in test_domains:
        try:
            result = socket.gethostbyname(domain)
            print_success(f"  {domain} → {result}")
        except socket.gaierror:
            print_warning(f"  {domain} → Resolution failed")

    # Check if DNS is encrypted
    console.print()
    print_divider("DNS Security Analysis")

    dot_out, _ = _run_cmd("ss -tlnp 2>/dev/null | grep ':853'")
    doh_running = bool(dot_out)
    print_info(f"DNS-over-TLS (port 853): {'[green]Active[/green]' if doh_running else '[yellow]Not detected[/yellow]'}")

    systemd_dns, _ = _run_cmd("systemctl is-active systemd-resolved 2>/dev/null")
    print_info(f"systemd-resolved: {'[green]Active[/green]' if 'active' in (systemd_dns or '') else '[dim]Inactive[/dim]'}")

    print_info("Recommendations:")
    print_info("  → Use DNS-over-HTTPS (DoH) or DNS-over-TLS (DoT) for privacy")
    print_info("  → Configure encrypted DNS: 1.1.1.1 (Cloudflare) or 8.8.8.8 (Google)")
    print_info("  → Use 'dnscrypt-proxy' for transparent DNS encryption")


def _listening_service_audit():
    """Audit all listening services — what's exposed and shouldn't be."""
    if not PSUTIL_AVAILABLE:
        print_error("psutil required.")
        return

    print_divider("Listening Service Audit")

    conns = psutil.net_connections(kind="inet")
    listeners = [c for c in conns if c.status == "LISTEN"]

    # Categorize risk
    HIGH_RISK_PORTS = {23, 21, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017}
    EXPECTED_PORTS = {22, 53, 80, 443, 8080}

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Listening Services Audit[/bold]")
    table.add_column("Port", width=7, justify="right", style="bright_cyan")
    table.add_column("Address", width=16)
    table.add_column("Process", width=16)
    table.add_column("PID", width=7, justify="right")
    table.add_column("Risk", width=12, justify="center")
    table.add_column("Notes", width=25)

    high_risk_count = 0

    for c in sorted(listeners, key=lambda x: x.laddr.port):
        port = c.laddr.port
        addr = c.laddr.ip

        proc_name = "—"
        if c.pid:
            try:
                proc_name = psutil.Process(c.pid).name()[:14]
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "?"

        if port in HIGH_RISK_PORTS:
            risk = "[bright_red]HIGH[/bright_red]"
            high_risk_count += 1
            note = "Consider disabling"
        elif port in EXPECTED_PORTS:
            risk = "[green]Expected[/green]"
            note = "Standard service"
        elif addr == "0.0.0.0" or addr == "::":
            risk = "[yellow]Exposed[/yellow]"
            note = "Bound to all interfaces"
        else:
            risk = "[green]Local[/green]"
            note = "Localhost only"

        table.add_row(str(port), addr, proc_name, str(c.pid or "—"), risk, note)

    console.print(table)
    console.print()

    if high_risk_count > 0:
        print_warning(f"{high_risk_count} high-risk services detected!")
    print_info(f"Total listening: {len(listeners)} services")


def run():
    """Main entry point for Network Threat Radar."""
    session = load_session()
    while True:
        print_module_banner("NETWORK THREAT RADAR", icon="🌐",
                            description="LIVE connections • IP intelligence • ARP detection • DNS privacy")
        print_menu([
            "📡  Live Connection Monitor (Real-time)",
            "🌍  IP Geolocation & Intelligence (Live API)",
            "🕸️   ARP Spoofing Anomaly Detector",
            "🔏  DNS Leak & Privacy Test",
            "🔌  Listening Service Audit",
        ], title="Network Threat Radar Menu")
        choice = get_menu_choice(5)
        if choice == 0:
            break
        elif choice == 1:
            _live_connection_monitor()
            add_xp(session, "network_radar", 20)
        elif choice == 2:
            _ip_geolocation_lookup()
            add_xp(session, "network_radar", 15)
            check_achievement(session, "ip_intel", "IP Intelligence", "Investigated an IP via live API")
        elif choice == 3:
            _arp_anomaly_detector()
            add_xp(session, "network_radar", 20)
        elif choice == 4:
            _dns_leak_test()
            add_xp(session, "network_radar", 15)
        elif choice == 5:
            _listening_service_audit()
            add_xp(session, "network_radar", 15)
        pause()
