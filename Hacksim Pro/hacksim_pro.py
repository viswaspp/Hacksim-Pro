#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║     HackSim Pro: Sentinel Matrix Security Suite v2.0        ║
║     ─────────────────────────────────────────────────────    ║
║     Advanced cybersecurity simulation & LIVE recon tool      ║
║     Target Platform: Kali Linux                             ║
╚══════════════════════════════════════════════════════════════╝

Usage:
    python3 hacksim_pro.py

Requirements:
    pip install psutil cryptography colorama tabulate rich
"""

import sys
import os

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rich.panel import Panel
from rich.align import Align
from rich.text import Text
from rich.table import Table
from rich import box

from utils.ui_helpers import (
    console, print_banner, print_menu, get_menu_choice,
    print_success, print_error, print_info, print_warning,
    print_divider, print_status_bar, print_matrix_rain,
    pause, clear_screen, ensure_data_dirs,
    load_session, save_session, add_xp, check_achievement,
)


def _check_dependencies():
    """Verify required packages are installed."""
    missing = []
    for pkg in ["psutil", "cryptography", "colorama", "tabulate", "rich"]:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        print_warning(f"Missing packages: {', '.join(missing)}")
        print_info(f"Install: pip install {' '.join(missing)}")
    return len(missing) == 0


def _show_profile(session):
    """Display user profile and achievements."""
    clear_screen()
    print_banner(show_matrix=False)
    print_divider("Operator Profile")
    print_status_bar(session)
    console.print()

    tools_used = session.get("tools_used", {})
    if tools_used:
        print_divider("Tool Usage Statistics")
        table = Table(box=box.ROUNDED, border_style="bright_cyan")
        table.add_column("Tool", style="bold bright_white", width=25)
        table.add_column("Uses", justify="center", width=10)
        table.add_column("Activity", width=30)
        for tool, count in sorted(tools_used.items(), key=lambda x: x[1], reverse=True):
            bar = f"[bright_cyan]{'█' * min(25, count)}[/bright_cyan]"
            table.add_row(tool.replace("_", " ").title(), str(count), bar)
        console.print(table)

    achievements = session.get("achievements", [])
    if achievements:
        console.print()
        print_divider("🏆 Achievements")
        for ach in achievements:
            console.print(f"  [bright_magenta]🏆[/bright_magenta] {ach.replace('_', ' ').title()}")

    console.print()
    print_info(f"First session: {session.get('first_session', 'Unknown')[:10]}")
    print_info(f"Sessions: {session.get('sessions_count', 0)}  │  Total XP: {session.get('xp', 0)}")


def _generate_report(session):
    """Generate an HTML security assessment report."""
    from datetime import datetime

    report_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "security_report.html")
    tools_used = session.get("tools_used", {})
    achievements = session.get("achievements", [])

    tool_rows = "\n".join(f"<tr><td>{t.replace('_',' ').title()}</td><td>{c}</td></tr>"
                          for t, c in sorted(tools_used.items(), key=lambda x: x[1], reverse=True))
    ach_items = "\n".join(f"<li>🏆 {a.replace('_',' ').title()}</li>" for a in achievements)

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>HackSim Pro — Security Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:'Segoe UI',system-ui,sans-serif;background:linear-gradient(135deg,#0a0a2e,#1a1a4e,#0d0d3d);
color:#e0e0f0;min-height:100vh;padding:40px 20px}}
.container{{max-width:900px;margin:0 auto}}
.header{{text-align:center;padding:40px;background:rgba(255,255,255,0.05);
border:1px solid rgba(0,255,255,0.2);border-radius:16px;margin-bottom:30px}}
.header h1{{font-size:2.2em;background:linear-gradient(90deg,#00ffff,#00ff88);
-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:10px}}
.header p{{color:#88aacc;font-size:.95em}}
.card{{background:rgba(255,255,255,0.05);border:1px solid rgba(0,255,255,0.15);
border-radius:12px;padding:24px;margin-bottom:20px}}
.card h2{{color:#00ffcc;margin-bottom:16px;font-size:1.3em;
border-bottom:1px solid rgba(0,255,255,0.1);padding-bottom:8px}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px}}
.stat-box{{background:rgba(0,255,255,0.05);border:1px solid rgba(0,255,255,0.1);
border-radius:10px;padding:20px;text-align:center}}
.stat-box .value{{font-size:2em;font-weight:bold;color:#00ffcc}}
.stat-box .label{{color:#88aacc;font-size:.85em;margin-top:4px}}
table{{width:100%;border-collapse:collapse}}
th{{background:rgba(0,255,255,0.1);color:#00ffcc;padding:10px;text-align:left}}
td{{padding:10px;border-bottom:1px solid rgba(255,255,255,0.05)}}
ul{{list-style:none}}li{{padding:6px 0}}
.footer{{text-align:center;color:#556677;margin-top:30px;font-size:.85em}}
</style></head><body><div class="container">
<div class="header"><h1>⟐ HackSim Pro: Sentinel Matrix ⟐</h1>
<p>Security Suite Activity Report — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p></div>
<div class="card"><h2>📊 Operator Summary</h2><div class="stats">
<div class="stat-box"><div class="value">{session.get('level',1)}</div><div class="label">Level</div></div>
<div class="stat-box"><div class="value">{session.get('xp',0)}</div><div class="label">Total XP</div></div>
<div class="stat-box"><div class="value">{len(achievements)}</div><div class="label">Achievements</div></div>
<div class="stat-box"><div class="value">{sum(tools_used.values())}</div><div class="label">Tools Used</div></div>
</div></div>
<div class="card"><h2>🔧 Tool Usage</h2><table><tr><th>Tool</th><th>Count</th></tr>
{tool_rows or "<tr><td colspan='2'>No tools used yet</td></tr>"}
</table></div>
<div class="card"><h2>🏆 Achievements</h2><ul>
{ach_items or "<li>No achievements earned yet</li>"}
</ul></div>
<div class="footer"><p>HackSim Pro v2.0 — Kali Linux — LIVE Mode</p></div>
</div></body></html>"""

    ensure_data_dirs()
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(html)
    print_success(f"Report generated: {report_path}")
    print_info("Open in your browser to view.")


def main():
    """Main application entry point."""
    _check_dependencies()
    ensure_data_dirs()

    session = load_session()
    session["sessions_count"] = session.get("sessions_count", 0) + 1
    save_session(session)

    if session["sessions_count"] == 1:
        check_achievement(session, "first_login", "First Login", "Welcome to HackSim Pro!")

    while True:
        try:
            print_banner()
            print_status_bar(session)
            console.print()

            print_menu([
                "🛡️   System Recon & Hardening Enforcer",
                "🌐  Network Threat Radar (LIVE)",
                "🔬  Forensic Artifact Collector",
                "🎯  Vulnerability Recon Engine (LIVE NVD)",
                "🕵️   OSINT & Reconnaissance Toolkit (LIVE)",
                "🔐  Cryptographic Warfare Lab",
                "🕸️   Threat Intelligence Aggregator (LIVE)",
                "📡  Wireless & Bluetooth Recon Scanner",
                "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━",
                "👤  Operator Profile & Stats",
                "📄  Generate Security Report (HTML)",
            ], title="⟐  MAIN MENU  ⟐", back_text="Exit HackSim Pro")

            choice = get_menu_choice(11)

            if choice == 0:
                console.print()
                print_matrix_rain(1)
                console.print(Panel(
                    Align.center(Text(
                        "\n  Stay secure. Stay vigilant. Stay learning.  \n\n"
                        "  ⟐ HackSim Pro: Sentinel Matrix — Signing Off ⟐  \n",
                        style="bold bright_cyan"
                    )),
                    border_style="bright_cyan", box=box.DOUBLE,
                ))
                save_session(session)
                sys.exit(0)

            elif choice == 1:
                from modules.system_audit import run as run_tool
                run_tool()
            elif choice == 2:
                from modules.password_lab import run as run_tool
                run_tool()
            elif choice == 3:
                from modules.file_integrity import run as run_tool
                run_tool()
            elif choice == 4:
                from modules.log_analyzer import run as run_tool
                run_tool()
            elif choice == 5:
                from modules.port_checker import run as run_tool
                run_tool()
            elif choice == 6:
                from modules.secure_notes import run as run_tool
                run_tool()
            elif choice == 7:
                from modules.backup_manager import run as run_tool
                run_tool()
            elif choice == 8:
                from modules.security_quiz import run as run_tool
                run_tool()
            elif choice == 9:
                continue  # Separator
            elif choice == 10:
                _show_profile(session)
                pause()
            elif choice == 11:
                _generate_report(session)
                add_xp(session, "report", 10)
                check_achievement(session, "reporter", "Reporter", "Generated a security report")
                pause()

            session = load_session()

        except KeyboardInterrupt:
            console.print()
            print_info("Use [bold]0[/bold] from the main menu to exit properly.")
            pause()
        except Exception as e:
            print_error(f"Error: {e}")
            pause()


if __name__ == "__main__":
    main()
