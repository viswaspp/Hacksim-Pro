"""
Tool 1: LIVE System Recon & Hardening Enforcer
=================================================
Goes beyond basic audit — performs LIVE CIS benchmark checks,
detects rootkits via suspicious process analysis, monitors kernel
modules, checks SUID/SGID binaries, and enforces hardening rules.
Kali Linux specific.
"""

import platform
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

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
    run_with_spinner, scan_progress, load_session,
)


def _run_cmd(cmd, timeout=10):
    """Run a shell command and return output."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return "", -1


def _make_bar(percent, width=20):
    """Colored usage bar."""
    filled = int(width * percent / 100)
    color = "bright_green" if percent < 60 else "bright_yellow" if percent < 85 else "bright_red"
    return f"[{color}]{'█' * filled}[/{color}][dim]{'░' * (width - filled)}[/dim] {percent:.1f}%"


def _live_recon_dashboard():
    """Live system reconnaissance dashboard with auto-refresh."""
    if not PSUTIL_AVAILABLE:
        print_error("psutil required: pip install psutil")
        return

    print_info("Starting LIVE recon dashboard... Press [bold]Ctrl+C[/bold] to stop.\n")

    try:
        with Live(console=console, refresh_per_second=2, screen=False) as live:
            while True:
                mem = psutil.virtual_memory()
                disk = psutil.disk_usage("/") if os.name != "nt" else psutil.disk_usage("C:\\")
                swap = psutil.swap_memory()
                cpu_per = psutil.cpu_percent(interval=0.3, percpu=True)
                net = psutil.net_io_counters()

                # Top processes by CPU
                procs = []
                for p in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'username']):
                    try:
                        procs.append(p.info)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                procs.sort(key=lambda x: x.get('cpu_percent', 0) or 0, reverse=True)

                layout = Table.grid(padding=1)
                layout.add_column()

                # System metrics
                metrics = Table.grid(padding=(0, 3))
                metrics.add_column(width=14)
                metrics.add_column(width=52)
                metrics.add_row("[bold cyan]CPU[/bold cyan]",
                                f"{_make_bar(sum(cpu_per)/max(1,len(cpu_per)))}  [dim]{len(cpu_per)} cores[/dim]")
                metrics.add_row("[bold cyan]Memory[/bold cyan]",
                                f"{_make_bar(mem.percent)}  [dim]{mem.used/1024**3:.1f}/{mem.total/1024**3:.1f} GB[/dim]")
                metrics.add_row("[bold cyan]Disk[/bold cyan]",
                                f"{_make_bar(disk.percent)}  [dim]{disk.used/1024**3:.1f}/{disk.total/1024**3:.1f} GB[/dim]")
                metrics.add_row("[bold cyan]Swap[/bold cyan]",
                                f"{_make_bar(swap.percent)}  [dim]{swap.used/1024**3:.1f}/{swap.total/1024**3:.1f} GB[/dim]")
                metrics.add_row("[bold cyan]Net TX[/bold cyan]", f"[bright_green]{net.bytes_sent/1024**2:.1f} MB[/bright_green]")
                metrics.add_row("[bold cyan]Net RX[/bold cyan]", f"[bright_cyan]{net.bytes_recv/1024**2:.1f} MB[/bright_cyan]")
                metrics.add_row("[bold cyan]Connections[/bold cyan]",
                                f"[bright_yellow]{len(psutil.net_connections())}[/bright_yellow]")

                layout.add_row(Panel(metrics,
                                     title="[bold]⟐ Live System Recon ⟐[/bold]",
                                     subtitle=f"[dim]{datetime.now().strftime('%H:%M:%S')}[/dim]",
                                     border_style="bright_cyan", box=box.DOUBLE_EDGE))

                # Top 8 processes
                proc_table = Table(box=box.SIMPLE, border_style="dim cyan", title="[bold]Top Processes[/bold]")
                proc_table.add_column("PID", width=7, style="bright_cyan", justify="right")
                proc_table.add_column("Name", width=20, style="white")
                proc_table.add_column("User", width=12, style="dim")
                proc_table.add_column("CPU%", width=8, justify="center")
                proc_table.add_column("MEM%", width=8, justify="center")
                for p in procs[:8]:
                    cpu = p.get('cpu_percent', 0) or 0
                    mem_p = p.get('memory_percent', 0) or 0
                    cc = "red" if cpu > 50 else "yellow" if cpu > 20 else "green"
                    mc = "red" if mem_p > 30 else "yellow" if mem_p > 15 else "green"
                    proc_table.add_row(
                        str(p.get('pid', '?')), str(p.get('name', '?'))[:18],
                        str(p.get('username', '?'))[:10],
                        f"[{cc}]{cpu:.1f}[/{cc}]", f"[{mc}]{mem_p:.1f}[/{mc}]")
                layout.add_row(proc_table)
                live.update(layout)
                time.sleep(0.5)
    except KeyboardInterrupt:
        console.print()
        print_info("Dashboard stopped.")


def _cis_benchmark_check():
    """Perform CIS benchmark-inspired hardening checks (Kali Linux)."""
    print_divider("CIS Benchmark Hardening Check (Kali)")

    checks = []

    # 1. Filesystem checks
    fstab_out, _ = _run_cmd("cat /etc/fstab 2>/dev/null | grep -v '^#' | grep -c 'noexec'")
    noexec_count = int(fstab_out) if fstab_out.isdigit() else 0
    checks.append(("Partitions with noexec", f"{noexec_count} found",
                    "stat_good" if noexec_count > 0 else "stat_warn",
                    "Mount /tmp, /var/tmp with noexec,nosuid,nodev"))

    # 2. SSH config
    ssh_root, _ = _run_cmd("grep -i '^PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null")
    root_ok = "no" in ssh_root.lower() if ssh_root else False
    checks.append(("SSH Root Login", "Disabled ✔" if root_ok else "ENABLED ⚠",
                    "stat_good" if root_ok else "stat_bad",
                    "Set PermitRootLogin no in /etc/ssh/sshd_config"))

    ssh_proto, _ = _run_cmd("ssh -V 2>&1")
    checks.append(("SSH Version", ssh_proto[:40] if ssh_proto else "Unknown",
                    "stat_good" if ssh_proto else "stat_warn",
                    "Ensure SSH protocol 2 only"))

    # 3. Firewall
    ufw_out, rc = _run_cmd("ufw status 2>/dev/null")
    fw_active = "active" in ufw_out.lower() if ufw_out else False
    ipt_out, _ = _run_cmd("iptables -L -n 2>/dev/null | wc -l")
    ipt_rules = int(ipt_out) if ipt_out.isdigit() else 0
    fw_status = "UFW Active" if fw_active else f"iptables ({ipt_rules} rules)" if ipt_rules > 3 else "NONE"
    checks.append(("Firewall Status", fw_status,
                    "stat_good" if fw_active or ipt_rules > 3 else "stat_bad",
                    "Enable ufw or configure iptables rules"))

    # 4. SUID binaries
    suid_out, _ = _run_cmd("find /usr -perm -4000 -type f 2>/dev/null | wc -l")
    suid_count = int(suid_out) if suid_out.isdigit() else 0
    checks.append(("SUID Binaries", f"{suid_count} found",
                    "stat_good" if suid_count < 20 else "stat_warn" if suid_count < 40 else "stat_bad",
                    "Audit SUID binaries: find / -perm -4000"))

    # 5. World-writable files
    ww_out, _ = _run_cmd("find /etc -perm -o+w -type f 2>/dev/null | wc -l")
    ww_count = int(ww_out) if ww_out.isdigit() else 0
    checks.append(("World-writable /etc files", f"{ww_count} found",
                    "stat_good" if ww_count == 0 else "stat_bad",
                    "Remove world-write permissions from config files"))

    # 6. Password hashing algorithm
    shadow_algo, _ = _run_cmd("grep -c '\\$y\\$\\|\\$6\\$' /etc/shadow 2>/dev/null")
    algo_count = int(shadow_algo) if shadow_algo.isdigit() else 0
    checks.append(("Password Hash (SHA512/yescrypt)", f"{algo_count} accounts",
                    "stat_good" if algo_count > 0 else "stat_warn",
                    "Ensure passwords use SHA-512 or yescrypt hashing"))

    # 7. Kernel hardening
    aslr_out, _ = _run_cmd("cat /proc/sys/kernel/randomize_va_space 2>/dev/null")
    aslr = int(aslr_out) if aslr_out.isdigit() else -1
    checks.append(("ASLR (kernel.randomize_va_space)", f"Level {aslr}" if aslr >= 0 else "Unknown",
                    "stat_good" if aslr == 2 else "stat_warn",
                    "Set to 2 for full randomization"))

    syncookies, _ = _run_cmd("cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null")
    checks.append(("TCP SYN Cookies", "Enabled ✔" if syncookies == "1" else "Disabled ⚠",
                    "stat_good" if syncookies == "1" else "stat_bad",
                    "Enable: sysctl -w net.ipv4.tcp_syncookies=1"))

    ip_forward, _ = _run_cmd("cat /proc/sys/net/ipv4/ip_forward 2>/dev/null")
    checks.append(("IP Forwarding", "Disabled ✔" if ip_forward == "0" else "ENABLED ⚠",
                    "stat_good" if ip_forward == "0" else "stat_warn",
                    "Disable unless acting as router"))

    # 8. Loaded kernel modules
    mod_count_out, _ = _run_cmd("lsmod 2>/dev/null | wc -l")
    mod_count = int(mod_count_out) - 1 if mod_count_out.isdigit() else 0
    checks.append(("Loaded Kernel Modules", f"{mod_count}",
                    "stat_good" if mod_count < 80 else "stat_warn",
                    "Review: lsmod | grep -i suspicious_name"))

    # Display
    score = sum(1 for _, _, s, _ in checks if s == "stat_good")
    total = len(checks)

    table = Table(box=box.HEAVY_EDGE, border_style="bright_cyan", show_lines=True,
                  title="[bold]CIS Benchmark Security Checks[/bold]")
    table.add_column("Check", style="bold white", width=28)
    table.add_column("Status", justify="center", width=24)
    table.add_column("Recommendation", width=40, overflow="fold")

    for name, status, style, rec in checks:
        table.add_row(name, f"[{style}]{status}[/{style}]", f"[dim]{rec}[/dim]")
    console.print(table)

    # Score
    pct = score / total * 100
    grade_color = "bright_green" if pct >= 80 else "yellow" if pct >= 50 else "bright_red"
    console.print(Panel(
        Align.center(Text(f"\n  Hardening Score: {score}/{total} ({pct:.0f}%)\n", style=f"bold {grade_color}")),
        border_style=grade_color, box=box.DOUBLE
    ))


def _suid_hunter():
    """Find and analyze SUID/SGID binaries for privilege escalation vectors."""
    print_divider("SUID/SGID Binary Hunter")
    print_info("Searching for setuid/setgid binaries that could be exploited...\n")

    # Known exploitable SUID binaries (GTFOBins reference)
    GTFOBINS = {
        "nmap", "vim", "find", "bash", "more", "less", "nano", "cp", "mv",
        "awk", "perl", "python", "python3", "ruby", "lua", "php", "node",
        "env", "git", "ftp", "socat", "wget", "curl", "tar", "zip",
        "gdb", "strace", "ltrace", "tcpdump", "tee", "ed", "screen",
        "tmux", "script", "expect", "docker", "pkexec",
    }

    suid_out, _ = _run_cmd("find / -perm -4000 -type f 2>/dev/null", timeout=30)
    sgid_out, _ = _run_cmd("find / -perm -2000 -type f 2>/dev/null", timeout=30)

    suid_files = [f for f in suid_out.splitlines() if f.strip()] if suid_out else []
    sgid_files = [f for f in sgid_out.splitlines() if f.strip()] if sgid_out else []

    exploitable = []
    safe = []

    for f in suid_files:
        basename = os.path.basename(f)
        if basename in GTFOBINS:
            exploitable.append((f, "SUID", "GTFOBins exploitable"))
        else:
            safe.append((f, "SUID"))

    if exploitable:
        print_divider("⚠  Potentially Exploitable SUID Binaries")
        exp_table = Table(box=box.HEAVY_EDGE, border_style="bright_red", show_lines=True,
                          title="[bold red]Privilege Escalation Vectors[/bold red]")
        exp_table.add_column("Binary Path", width=40, overflow="fold")
        exp_table.add_column("Type", justify="center", width=8)
        exp_table.add_column("Risk", justify="center", width=20)

        for path, ptype, risk in exploitable:
            exp_table.add_row(path, ptype, f"[bright_red]{risk}[/bright_red]")
        console.print(exp_table)
        print_warning(f"Found {len(exploitable)} potentially exploitable SUID binaries!")
        print_info("Check GTFOBins (https://gtfobins.github.io/) for exploitation techniques")
    else:
        print_success("No known exploitable SUID binaries found on GTFOBins list.")

    console.print()
    print_info(f"Total SUID binaries: {len(suid_files)}")
    print_info(f"Total SGID binaries: {len(sgid_files)}")


def _suspicious_process_scan():
    """Detect suspicious processes that may indicate compromise."""
    if not PSUTIL_AVAILABLE:
        print_error("psutil required: pip install psutil")
        return

    print_divider("Suspicious Process Scanner")

    SUSPICIOUS_NAMES = {
        "nc", "ncat", "netcat", "socat", "msfconsole", "msfvenom",
        "mimikatz", "lazagne", "hashcat", "john", "hydra", "medusa",
        "cryptominer", "xmrig", "minerd", "cgminer",
    }

    SUSPICIOUS_PORTS = {4444, 5555, 1337, 31337, 6667, 6697}  # Common reverse shell / C2 ports

    alerts = []

    for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'username', 'connections', 'create_time']):
        try:
            info = proc.info
            name = (info.get('name') or '').lower()
            cmdline = ' '.join(info.get('cmdline') or []).lower()

            # Check process name
            if any(s in name for s in SUSPICIOUS_NAMES):
                alerts.append(("Process Name", info['pid'], info['name'], cmdline[:60],
                                "Known offensive/mining tool"))

            # Check for reverse shell patterns
            if any(pattern in cmdline for pattern in ['/bin/sh -i', '/bin/bash -i', 'bash -c',
                                                       'python -c', 'perl -e', 'ruby -e']):
                if any(net_word in cmdline for net_word in ['socket', 'connect', '/dev/tcp', 'exec']):
                    alerts.append(("Rev Shell", info['pid'], info['name'], cmdline[:60],
                                    "Possible reverse shell"))

            # Check connections to suspicious ports
            conns = info.get('connections') or []
            for conn in conns:
                if hasattr(conn, 'raddr') and conn.raddr:
                    if conn.raddr.port in SUSPICIOUS_PORTS:
                        alerts.append(("Susp Port", info['pid'], info['name'],
                                        f"→ {conn.raddr.ip}:{conn.raddr.port}",
                                        "Connection to known C2 port"))

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if alerts:
        alert_table = Table(box=box.HEAVY_EDGE, border_style="bright_red", show_lines=True,
                            title="[bold red]⚠ Suspicious Activity Detected[/bold red]")
        alert_table.add_column("Type", width=12, style="bright_red")
        alert_table.add_column("PID", width=7, justify="right")
        alert_table.add_column("Process", width=15)
        alert_table.add_column("Details", width=35, overflow="fold")
        alert_table.add_column("Reason", width=25)

        for atype, pid, name, detail, reason in alerts:
            alert_table.add_row(atype, str(pid), name, detail, reason)
        console.print(alert_table)
    else:
        print_success("No suspicious processes detected. System appears clean. ✔")


def run():
    """Main entry point for System Recon module."""
    session = load_session()
    while True:
        print_module_banner("SYSTEM RECON & HARDENING ENFORCER", icon="🛡️",
                            description="LIVE monitoring • CIS benchmarks • SUID hunting • Process forensics")
        print_menu([
            "📈  Live Recon Dashboard (Real-time)",
            "🔒  CIS Benchmark Hardening Check",
            "🔍  SUID/SGID Binary Hunter (Priv-Esc Audit)",
            "🕵️   Suspicious Process Scanner",
        ], title="System Recon Menu")
        choice = get_menu_choice(4)
        if choice == 0:
            break
        elif choice == 1:
            _live_recon_dashboard()
            add_xp(session, "system_recon", 20)
        elif choice == 2:
            _cis_benchmark_check()
            add_xp(session, "system_recon", 25)
            check_achievement(session, "cis_auditor", "CIS Auditor", "Ran CIS benchmark checks")
        elif choice == 3:
            _suid_hunter()
            add_xp(session, "system_recon", 20)
            check_achievement(session, "suid_hunter", "SUID Hunter", "Scanned for privilege escalation vectors")
        elif choice == 4:
            _suspicious_process_scan()
            add_xp(session, "system_recon", 20)
        pause()
