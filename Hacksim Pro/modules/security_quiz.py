"""
Tool 8: Wireless & Bluetooth Recon Scanner
=============================================
Scans wireless interfaces, detects nearby WiFi networks,
analyzes encryption types, detects rogue access points,
scans Bluetooth devices, and checks wireless security posture.
Kali Linux focused — uses iwconfig, iw, nmcli, hcitool.
"""

import subprocess
import re
import time
from datetime import datetime
from collections import defaultdict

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
    run_with_spinner, load_session,
)


def _run_cmd(cmd, timeout=15):
    """Run a shell command safely."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return "", -1


def _wifi_interface_scan():
    """Scan for wireless interfaces and their capabilities."""
    print_divider("Wireless Interface Scanner")

    # Try iw dev first
    iw_out, _ = _run_cmd("iw dev 2>/dev/null")
    if not iw_out:
        # Fallback to iwconfig
        iw_out, _ = _run_cmd("iwconfig 2>/dev/null")

    if not iw_out:
        print_error("No wireless tools found. Install: [bold]sudo apt install wireless-tools iw[/bold]")
        return

    console.print(Panel(iw_out, border_style="bright_cyan", box=box.ROUNDED,
                        title="[bold]Wireless Interfaces[/bold]"))

    # Check monitor mode capability
    console.print()
    print_divider("Interface Capabilities")

    phy_out, _ = _run_cmd("iw phy 2>/dev/null | grep -A 5 'Supported interface modes'")
    if phy_out:
        supports_monitor = "monitor" in phy_out.lower()
        console.print(Panel(phy_out, border_style="dim cyan", box=box.ROUNDED,
                            title="[bold]PHY Capabilities[/bold]"))
        if supports_monitor:
            print_success("Monitor mode: [bold bright_green]SUPPORTED[/bold bright_green]")
        else:
            print_warning("Monitor mode: [bold yellow]NOT SUPPORTED[/bold yellow]")
    else:
        print_info("Cannot read PHY capabilities.")

    # Check if NetworkManager is running
    nm_out, _ = _run_cmd("systemctl is-active NetworkManager 2>/dev/null")
    print_info(f"NetworkManager: {'[green]Active[/green]' if 'active' in (nm_out or '') else '[dim]Inactive[/dim]'}")

    # Wireless driver info
    for iface in ["wlan0", "wlan1", "wlp0s20f3"]:
        driver_out, _ = _run_cmd(f"ethtool -i {iface} 2>/dev/null | grep driver")
        if driver_out:
            print_info(f"{iface} driver: {driver_out}")


def _wifi_network_scan():
    """Scan nearby WiFi networks with security analysis."""
    print_divider("WiFi Network Scanner")

    # Try nmcli first (most reliable on Kali)
    scan_out, rc = _run_cmd("nmcli -t -f SSID,BSSID,SIGNAL,SECURITY,CHAN,FREQ dev wifi list 2>/dev/null", timeout=20)

    if not scan_out:
        # Try iw scan
        scan_out, rc = _run_cmd("sudo iw dev wlan0 scan 2>/dev/null | grep -E '(SSID|signal|RSN|WPA|freq)' | head -60")

    if not scan_out:
        print_error("WiFi scan failed. Ensure wireless interface is available.")
        print_info("Try: [bold]sudo nmcli dev wifi rescan && nmcli dev wifi list[/bold]")
        return

    lines = scan_out.splitlines()

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Nearby WiFi Networks[/bold]")
    table.add_column("SSID", width=25)
    table.add_column("BSSID", width=19)
    table.add_column("Signal", width=8, justify="center")
    table.add_column("Security", width=16, justify="center")
    table.add_column("Channel", width=8, justify="center")

    open_count = 0
    wep_count = 0

    for line in lines:
        parts = line.split(":")
        if len(parts) >= 4:
            ssid = parts[0] or "[Hidden]"
            bssid = ":".join(parts[1:7]) if len(parts) >= 7 else parts[1]
            # Reconstruct from nmcli format
            remaining = ":".join(parts[7:]) if len(parts) > 7 else ""
            signal = parts[-3] if len(parts) >= 5 else "?"
            security = parts[-2] if len(parts) >= 5 else "?"
            channel = parts[-1] if len(parts) >= 5 else "?"

            # Simple parsing for nmcli -t output
            try:
                fields = line.split(":")
                if len(fields) >= 4:
                    ssid = fields[0] or "[Hidden]"
                    bssid = fields[1] if fields[1] else "?"
                    signal = fields[2] if len(fields) > 2 else "?"
                    security = fields[3] if len(fields) > 3 else "Open"
                    channel = fields[4] if len(fields) > 4 else "?"
            except (IndexError, ValueError):
                continue

            # Security assessment
            sec_upper = security.upper() if security else ""
            if not security or security.lower() in ("", "--", "none", "open"):
                sec_display = "[bright_red]OPEN ⚠[/bright_red]"
                open_count += 1
            elif "WEP" in sec_upper:
                sec_display = "[red]WEP (Weak)[/red]"
                wep_count += 1
            elif "WPA3" in sec_upper:
                sec_display = "[bright_green]WPA3[/bright_green]"
            elif "WPA2" in sec_upper:
                sec_display = "[green]WPA2[/green]"
            elif "WPA" in sec_upper:
                sec_display = "[yellow]WPA[/yellow]"
            else:
                sec_display = f"[dim]{security}[/dim]"

            # Signal strength coloring
            try:
                sig_val = int(signal)
                sig_color = "green" if sig_val > 70 else "yellow" if sig_val > 40 else "red"
                signal_display = f"[{sig_color}]{signal}%[/{sig_color}]"
            except ValueError:
                signal_display = signal

            table.add_row(ssid[:24], bssid[:18], signal_display, sec_display, str(channel)[:4])

    console.print(table)

    # Security alerts
    console.print()
    if open_count > 0:
        print_error(f"⚠ {open_count} OPEN (unencrypted) network(s) detected!")
        print_info("  → Open networks expose all traffic to eavesdropping")
    if wep_count > 0:
        print_error(f"⚠ {wep_count} WEP network(s) detected — WEP is crackable in minutes!")
        print_info("  → WEP should be upgraded to WPA2 or WPA3 immediately")


def _rogue_ap_detector():
    """Detect potential rogue access points (evil twin detection)."""
    print_divider("Rogue Access Point Detector")
    print_info("Scanning for duplicate SSIDs with different BSSIDs (evil twin indicators)...\n")

    scan_out, _ = _run_cmd("nmcli -t -f SSID,BSSID,SIGNAL,SECURITY dev wifi list 2>/dev/null", timeout=20)

    if not scan_out:
        print_error("Cannot scan WiFi networks.")
        return

    ssid_map = defaultdict(list)
    for line in scan_out.splitlines():
        parts = line.split(":")
        if parts:
            ssid = parts[0]
            bssid = parts[1] if len(parts) > 1 else "?"
            signal = parts[2] if len(parts) > 2 else "?"
            security = parts[3] if len(parts) > 3 else "?"
            if ssid:
                ssid_map[ssid].append({"bssid": bssid, "signal": signal, "security": security})

    # Find duplicates (potential evil twins)
    rogues = {ssid: aps for ssid, aps in ssid_map.items() if len(aps) > 1}

    if rogues:
        print_warning(f"Found {len(rogues)} SSID(s) with multiple access points:")
        console.print()

        for ssid, aps in rogues.items():
            tree = Tree(f"[bold bright_yellow]⚠ {ssid}[/bold bright_yellow] ({len(aps)} APs)")

            # Check for security mismatches (strongest indicator of evil twin)
            securities = set(ap["security"] for ap in aps)
            mismatch = len(securities) > 1

            for ap in aps:
                sec = ap["security"]
                if mismatch and (not sec or sec.lower() in ("", "--", "none", "open")):
                    tree.add(f"[bright_red]⚠ BSSID: {ap['bssid']}  Signal: {ap['signal']}  "
                             f"Security: OPEN — POSSIBLE EVIL TWIN![/bright_red]")
                else:
                    tree.add(f"[dim]BSSID: {ap['bssid']}  Signal: {ap['signal']}  Security: {sec}[/dim]")

            console.print(tree)
            console.print()

            if mismatch:
                print_error(f"  SECURITY MISMATCH on '{ssid}' — strong evil twin indicator!")
    else:
        print_success("No duplicate SSIDs detected. Environment appears clean. ✔")


def _bluetooth_scanner():
    """Scan for nearby Bluetooth devices."""
    print_divider("Bluetooth Device Scanner")

    # Check if Bluetooth is available
    bt_status, _ = _run_cmd("hciconfig 2>/dev/null")
    if not bt_status:
        bt_status, _ = _run_cmd("bluetoothctl show 2>/dev/null")

    if not bt_status:
        print_error("Bluetooth tools not available. Install: [bold]sudo apt install bluez[/bold]")
        return

    console.print(Panel(bt_status, border_style="bright_cyan", box=box.ROUNDED,
                        title="[bold]Bluetooth Controller Status[/bold]"))

    console.print()
    print_info("Scanning for Bluetooth devices (10 second scan)...")

    # Try bluetoothctl scan
    scan_out, _ = _run_cmd("timeout 10 bluetoothctl scan on 2>/dev/null & sleep 10 && bluetoothctl devices 2>/dev/null", timeout=15)

    if not scan_out:
        # Try hcitool
        scan_out, _ = _run_cmd("timeout 10 hcitool scan 2>/dev/null", timeout=15)

    if scan_out:
        console.print()
        print_divider("Discovered Bluetooth Devices")
        for line in scan_out.splitlines():
            if "Device" in line or ":" in line:
                console.print(f"  [bright_cyan]📱[/bright_cyan] {line.strip()}")
    else:
        print_info("No Bluetooth devices found or scan timed out.")
        print_info("Try: [bold]sudo hcitool scan[/bold] or [bold]bluetoothctl scan on[/bold]")


def _wireless_security_audit():
    """Comprehensive wireless security posture check."""
    print_divider("Wireless Security Posture Audit")

    checks = []

    # 1. Check connected WiFi security
    conn_out, _ = _run_cmd("nmcli -t -f active,ssid,security dev wifi 2>/dev/null | grep '^yes'")
    if conn_out:
        parts = conn_out.split(":")
        ssid = parts[1] if len(parts) > 1 else "?"
        security = parts[2] if len(parts) > 2 else "?"

        if "WPA3" in security.upper():
            checks.append(("Connected WiFi Security", f"{ssid} — WPA3", "stat_good"))
        elif "WPA2" in security.upper():
            checks.append(("Connected WiFi Security", f"{ssid} — WPA2", "stat_good"))
        elif security and security.upper() not in ("", "--", "NONE"):
            checks.append(("Connected WiFi Security", f"{ssid} — {security}", "stat_warn"))
        else:
            checks.append(("Connected WiFi Security", f"{ssid} — OPEN ⚠", "stat_bad"))
    else:
        checks.append(("Connected WiFi Security", "Not connected", "muted"))

    # 2. WiFi driver
    driver_out, _ = _run_cmd("lsmod 2>/dev/null | grep -i 'iwl\\|ath\\|rtl\\|brcm'")
    driver_name = driver_out.split()[0] if driver_out else "Unknown"
    checks.append(("WiFi Driver", driver_name, "stat_good" if driver_out else "stat_warn"))

    # 3. MAC randomization
    mac_rand, _ = _run_cmd("nmcli connection show --active 2>/dev/null | head -3")
    checks.append(("MAC Randomization", "Check NetworkManager settings", "stat_warn"))

    # 4. WiFi power management
    power_out, _ = _run_cmd("iwconfig 2>/dev/null | grep 'Power Management'")
    if "off" in (power_out or "").lower():
        checks.append(("WiFi Power Management", "Off", "stat_good"))
    else:
        checks.append(("WiFi Power Management", "On (may cause issues)", "stat_warn"))

    # 5. Available security tools
    tools = {
        "aircrack-ng": "WiFi auditing suite",
        "wifite": "Automated WiFi attack tool",
        "reaver": "WPS PIN bruteforce",
        "bettercap": "Network attack framework",
        "kismet": "Wireless network detector",
    }

    for tool, desc in tools.items():
        which_out, rc = _run_cmd(f"which {tool} 2>/dev/null")
        checks.append((f"Tool: {tool}", "Installed" if which_out else "Not installed",
                        "stat_good" if which_out else "muted"))

    # Display
    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Wireless Security Posture[/bold]")
    table.add_column("Check", width=28, style="bold white")
    table.add_column("Status", width=35, justify="center")

    for name, status, style in checks:
        table.add_row(name, f"[{style}]{status}[/{style}]")

    console.print(table)


def run():
    """Main entry point for Wireless Recon Scanner."""
    session = load_session()
    while True:
        print_module_banner("WIRELESS & BLUETOOTH RECON", icon="📡",
                            description="WiFi scanning • Rogue AP detection • Bluetooth recon • Security audit")
        print_menu([
            "📡  Wireless Interface Scanner",
            "🔍  WiFi Network Scanner (Live)",
            "⚠️   Rogue Access Point Detector (Evil Twin)",
            "📱  Bluetooth Device Scanner",
            "🛡️   Wireless Security Posture Audit",
        ], title="Wireless Recon Menu")
        choice = get_menu_choice(5)
        if choice == 0:
            break
        elif choice == 1:
            _wifi_interface_scan()
            add_xp(session, "wireless_recon", 15)
        elif choice == 2:
            _wifi_network_scan()
            add_xp(session, "wireless_recon", 20)
            check_achievement(session, "wifi_scanner", "WiFi Scanner", "Scanned nearby wireless networks")
        elif choice == 3:
            _rogue_ap_detector()
            add_xp(session, "wireless_recon", 25)
            check_achievement(session, "evil_twin_hunter", "Evil Twin Hunter",
                              "Scanned for rogue access points")
        elif choice == 4:
            _bluetooth_scanner()
            add_xp(session, "wireless_recon", 15)
        elif choice == 5:
            _wireless_security_audit()
            add_xp(session, "wireless_recon", 15)
        pause()
