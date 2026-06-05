"""
Tool 3: LIVE Forensic Artifact Collector
==========================================
Extracts forensic artifacts from the system: recently modified files,
login history, scheduled tasks (cron), shell history, USB device history,
and generates a forensic timeline. Kali Linux focused.
"""

import os
import subprocess
import time
import glob
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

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


def _recently_modified_files():
    """Find files modified in the last N minutes — detect unauthorized changes."""
    console.print()
    try:
        minutes = int(console.input("  [bold bright_yellow]Scan for files modified in last N minutes (default 60):[/bold bright_yellow] ") or "60")
    except ValueError:
        minutes = 60

    print_divider(f"Files Modified in Last {minutes} Minutes")

    # Key directories to check
    dirs_to_scan = ["/etc", "/var/log", "/tmp", "/root", "/home"]
    existing_dirs = [d for d in dirs_to_scan if os.path.isdir(d)]

    if not existing_dirs:
        print_error("No standard directories found to scan.")
        return

    cmd = f"find {' '.join(existing_dirs)} -type f -mmin -{minutes} 2>/dev/null | head -100"
    output, rc = _run_cmd(cmd, timeout=30)

    if not output:
        print_info("No recently modified files found.")
        return

    files = output.splitlines()

    # Categorize by directory
    categories = defaultdict(list)
    for f in files:
        if f.startswith("/etc"):
            categories["🔧 Configuration (/etc)"].append(f)
        elif f.startswith("/var/log"):
            categories["📋 Logs (/var/log)"].append(f)
        elif f.startswith("/tmp"):
            categories["⚠  Temporary (/tmp)"].append(f)
        elif f.startswith("/root") or f.startswith("/home"):
            categories["👤 User Files"].append(f)
        else:
            categories["📁 Other"].append(f)

    tree = Tree(f"[bold bright_cyan]📂 Recently Modified Files ({len(files)} total)[/bold bright_cyan]")

    SUSPICIOUS_EXTENSIONS = {".sh", ".py", ".pl", ".rb", ".php", ".elf", ".bin"}

    for category, file_list in categories.items():
        branch = tree.add(f"[bold]{category}[/bold] ({len(file_list)})")
        for f in file_list[:20]:
            ext = os.path.splitext(f)[1].lower()
            if ext in SUSPICIOUS_EXTENSIONS:
                branch.add(f"[bright_red]⚠ {f}[/bright_red]  [dim](executable/script)[/dim]")
            elif f.startswith("/etc"):
                branch.add(f"[yellow]{f}[/yellow]")
            else:
                branch.add(f"[dim]{f}[/dim]")
        if len(file_list) > 20:
            branch.add(f"[dim]... and {len(file_list) - 20} more[/dim]")

    console.print(tree)

    # Alert on suspicious files
    suspicious = [f for f in files if os.path.splitext(f)[1].lower() in SUSPICIOUS_EXTENSIONS
                  and "/tmp" in f]
    if suspicious:
        console.print()
        print_error(f"⚠ {len(suspicious)} suspicious executable/script file(s) in /tmp!")
        for s in suspicious[:5]:
            print_error(f"  → {s}")


def _login_history_analyzer():
    """Analyze login history from wtmp/auth logs."""
    print_divider("Login History Analysis")

    # Try 'last' command
    last_out, rc = _run_cmd("last -n 30 -F 2>/dev/null || last -n 30 2>/dev/null")
    if not last_out:
        print_error("Cannot read login history. Try: 'last' command")
        return

    lines = last_out.splitlines()

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]Login History (last 30)[/bold]")
    table.add_column("User", width=12, style="bold bright_cyan")
    table.add_column("Terminal", width=10)
    table.add_column("Source IP", width=18)
    table.add_column("Login Time", width=25)
    table.add_column("Duration", width=15)

    for line in lines[:30]:
        if not line.strip() or line.startswith("wtmp") or line.startswith("reboot"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            user = parts[0]
            terminal = parts[1]
            # Try to extract IP/hostname
            remaining = " ".join(parts[2:])
            table.add_row(user, terminal, "", remaining[:25], "")

    console.print(table)

    # Failed login attempts
    console.print()
    print_divider("Failed Login Attempts")
    lastb_out, rc = _run_cmd("lastb -n 20 2>/dev/null")
    if lastb_out:
        console.print(Panel(lastb_out, border_style="bright_red", box=box.ROUNDED,
                            title="[bold red]Failed Logins (lastb)[/bold red]"))
    else:
        print_info("No failed login data available (try with sudo for 'lastb')")

    # Currently logged in
    console.print()
    print_divider("Currently Logged-In Users")
    who_out, _ = _run_cmd("who 2>/dev/null")
    if who_out:
        console.print(Panel(who_out, border_style="bright_green", box=box.ROUNDED,
                            title="[bold green]Active Sessions[/bold green]"))
    else:
        print_info("No active sessions detected or 'who' not available.")


def _cron_job_inspector():
    """Inspect all scheduled cron jobs for persistence mechanisms."""
    print_divider("Cron Job Inspector (Persistence Detection)")

    cron_sources = [
        ("System Crontab", "cat /etc/crontab 2>/dev/null"),
        ("Cron.d Directory", "ls -la /etc/cron.d/ 2>/dev/null"),
        ("User Crontab (root)", "crontab -l 2>/dev/null"),
        ("Cron.daily", "ls /etc/cron.daily/ 2>/dev/null"),
        ("Cron.hourly", "ls /etc/cron.hourly/ 2>/dev/null"),
        ("Systemd Timers", "systemctl list-timers --no-pager 2>/dev/null | head -20"),
        ("At Jobs", "atq 2>/dev/null"),
    ]

    SUSPICIOUS_PATTERNS = ["curl", "wget", "nc ", "ncat", "bash -i", "/dev/tcp",
                            "python -c", "perl -e", "base64", "eval", "exec"]

    tree = Tree("[bold bright_cyan]⏰ Scheduled Tasks & Persistence Mechanisms[/bold bright_cyan]")

    alerts = []

    for name, cmd in cron_sources:
        output, rc = _run_cmd(cmd)
        branch = tree.add(f"[bold]{name}[/bold]")

        if not output:
            branch.add("[dim]No entries found[/dim]")
            continue

        for line in output.splitlines()[:15]:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Check for suspicious patterns
            is_suspicious = any(p in line.lower() for p in SUSPICIOUS_PATTERNS)
            if is_suspicious:
                branch.add(f"[bright_red]⚠ {line}[/bright_red]")
                alerts.append((name, line))
            else:
                branch.add(f"[dim]{line[:80]}[/dim]")

    console.print(tree)

    if alerts:
        console.print()
        print_error(f"⚠ {len(alerts)} suspicious scheduled task(s) detected!")
        alert_table = Table(box=box.HEAVY_EDGE, border_style="bright_red",
                            title="[bold red]Suspicious Cron Entries[/bold red]")
        alert_table.add_column("Source", width=20)
        alert_table.add_column("Command", width=55, overflow="fold")
        for source, cmd_line in alerts:
            alert_table.add_row(source, cmd_line)
        console.print(alert_table)
        print_warning("These could be malicious persistence mechanisms!")
    else:
        print_success("No suspicious cron entries detected. ✔")


def _shell_history_forensics():
    """Extract and analyze shell history for forensic evidence."""
    print_divider("Shell History Forensics")

    # Find shell history files
    history_files = []
    for pattern in ["/root/.*history", "/home/*/.*history", "/root/.zsh_history",
                    "/home/*/.zsh_history"]:
        history_files.extend(glob.glob(pattern))

    if not history_files:
        print_warning("No shell history files found. May need elevated privileges.")
        return

    SUSPICIOUS_COMMANDS = [
        "chmod 777", "chmod +s", "wget ", "curl ", "nc -", "ncat ",
        "python -c", "perl -e", "base64 -d", "dd if=", "mkfs",
        "iptables -F", "ufw disable", "passwd", "useradd", "usermod",
        "/dev/tcp", "/dev/udp", "rm -rf /", "history -c",
    ]

    all_suspicious = []

    for hfile in history_files:
        try:
            with open(hfile, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()

            console.print(f"\n  [bold bright_cyan]{hfile}[/bold bright_cyan] ({len(lines)} entries)")

            for i, line in enumerate(lines):
                line = line.strip()
                if any(s in line.lower() for s in SUSPICIOUS_COMMANDS):
                    all_suspicious.append((hfile, i + 1, line))

        except (IOError, PermissionError) as e:
            print_warning(f"  Cannot read {hfile}: {e}")

    if all_suspicious:
        console.print()
        print_divider("⚠  Suspicious Commands Found")
        sus_table = Table(box=box.HEAVY_EDGE, border_style="bright_red", show_lines=True,
                          title="[bold red]Forensic Alerts[/bold red]")
        sus_table.add_column("File", width=25, overflow="fold")
        sus_table.add_column("Line", width=6, justify="right")
        sus_table.add_column("Command", width=45, overflow="fold")

        for hfile, line_no, cmd in all_suspicious[:20]:
            sus_table.add_row(os.path.basename(hfile), str(line_no), f"[bright_red]{cmd[:60]}[/bright_red]")
        console.print(sus_table)

        print_warning(f"Found {len(all_suspicious)} suspicious command(s) in history!")
    else:
        print_success("No suspicious commands detected in shell history. ✔")


def _usb_device_history():
    """Extract USB device connection history."""
    print_divider("USB Device History")

    # dmesg for USB
    usb_dmesg, _ = _run_cmd("dmesg 2>/dev/null | grep -i 'usb' | grep -i 'new\\|product\\|manufacturer\\|serial' | tail -30")

    if usb_dmesg:
        console.print(Panel(usb_dmesg, border_style="bright_cyan", box=box.ROUNDED,
                            title="[bold]USB Events (dmesg)[/bold]"))
    else:
        print_info("No USB events in dmesg (try with sudo)")

    # syslog USB
    console.print()
    usb_syslog, _ = _run_cmd("grep -i 'usb' /var/log/syslog 2>/dev/null | tail -15")
    if usb_syslog:
        console.print(Panel(usb_syslog, border_style="dim cyan", box=box.ROUNDED,
                            title="[bold]USB Events (syslog)[/bold]"))

    # lsusb current
    console.print()
    lsusb_out, _ = _run_cmd("lsusb 2>/dev/null")
    if lsusb_out:
        print_divider("Currently Connected USB Devices")
        for line in lsusb_out.splitlines():
            console.print(f"  [bright_cyan]🔌[/bright_cyan] {line}")
    else:
        print_info("lsusb not available.")


def _generate_forensic_timeline():
    """Generate a consolidated forensic timeline."""
    print_divider("Forensic Timeline Generator")
    print_info("Collecting forensic artifacts across the system...\n")

    timeline = []

    # Auth log events
    auth_out, _ = _run_cmd("grep -E '(Failed|Accepted|Invalid|session opened|session closed)' /var/log/auth.log 2>/dev/null | tail -30")
    if auth_out:
        for line in auth_out.splitlines():
            timeline.append(("Auth", line[:80]))

    # Syslog recent
    sys_out, _ = _run_cmd("tail -20 /var/log/syslog 2>/dev/null")
    if sys_out:
        for line in sys_out.splitlines():
            timeline.append(("System", line[:80]))

    # Kernel messages
    kern_out, _ = _run_cmd("dmesg --time-format iso 2>/dev/null | tail -10 || dmesg | tail -10")
    if kern_out:
        for line in kern_out.splitlines():
            timeline.append(("Kernel", line[:80]))

    if not timeline:
        print_warning("No timeline events collected. Try running with sudo.")
        return

    tree = Tree(f"[bold bright_cyan]📅 Forensic Timeline ({len(timeline)} events)[/bold bright_cyan]")

    current_source = None
    for source, event in timeline:
        if source != current_source:
            current_source = source
            branch = tree.add(f"[bold]{source}[/bold]")
        color = "red" if "fail" in event.lower() or "error" in event.lower() else "dim"
        branch.add(f"[{color}]{event}[/{color}]")

    console.print(tree)

    # Save timeline
    timeline_path = DATA_DIR / f"forensic_timeline_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    DATA_DIR.mkdir(exist_ok=True)
    with open(timeline_path, "w", encoding="utf-8") as f:
        for source, event in timeline:
            f.write(f"[{source}] {event}\n")
    print_success(f"Timeline saved: {timeline_path}")


def run():
    """Main entry point for Forensic Artifact Collector."""
    session = load_session()
    while True:
        print_module_banner("FORENSIC ARTIFACT COLLECTOR", icon="🔬",
                            description="File forensics • Login history • Cron persistence • Shell analysis • USB tracking")
        print_menu([
            "📁  Recently Modified File Scanner",
            "👤  Login History Analyzer",
            "⏰  Cron Job / Persistence Inspector",
            "🐚  Shell History Forensics",
            "🔌  USB Device History",
            "📅  Generate Forensic Timeline",
        ], title="Forensic Collector Menu")
        choice = get_menu_choice(6)
        if choice == 0:
            break
        elif choice == 1:
            _recently_modified_files()
            add_xp(session, "forensics", 15)
        elif choice == 2:
            _login_history_analyzer()
            add_xp(session, "forensics", 15)
        elif choice == 3:
            _cron_job_inspector()
            add_xp(session, "forensics", 20)
            check_achievement(session, "persistence_hunter", "Persistence Hunter",
                              "Inspected cron jobs for persistence mechanisms")
        elif choice == 4:
            _shell_history_forensics()
            add_xp(session, "forensics", 20)
        elif choice == 5:
            _usb_device_history()
            add_xp(session, "forensics", 10)
        elif choice == 6:
            _generate_forensic_timeline()
            add_xp(session, "forensics", 25)
            check_achievement(session, "timeline_builder", "Timeline Builder",
                              "Generated a forensic timeline")
        pause()
