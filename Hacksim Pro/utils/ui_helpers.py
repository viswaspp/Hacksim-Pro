"""
HackSim Pro: Sentinel Matrix Security Suite
============================================
Shared UI utilities — Rich-powered premium terminal interface.
Provides banners, styled prompts, panels, progress indicators, and
consistent branding across all modules.

Target Platform: Kali Linux
"""

import os
import sys
import time
import json
import random
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich.align import Align
from rich.columns import Columns
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.prompt import Prompt, IntPrompt, Confirm
from rich.theme import Theme
from rich.style import Style
from rich.rule import Rule
from rich.live import Live
from rich.layout import Layout
from rich.markdown import Markdown
from rich import box

# ──────────────────────── Theme & Console ────────────────────────

HACKSIM_THEME = Theme({
    "info":       "bold cyan",
    "success":    "bold green",
    "warning":    "bold yellow",
    "danger":     "bold red",
    "highlight":  "bold magenta",
    "muted":      "dim white",
    "accent":     "bold bright_blue",
    "header":     "bold bright_white on rgb(20,20,60)",
    "menu_num":   "bold bright_cyan",
    "menu_item":  "white",
    "banner":     "bold bright_green",
    "stat_good":  "bold green",
    "stat_bad":   "bold red",
    "stat_warn":  "bold yellow",
})

console = Console(theme=HACKSIM_THEME)

# ──────────────────────── Paths ────────────────────────

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
BACKUPS_DIR = DATA_DIR / "backups"
SESSION_FILE = DATA_DIR / "session.json"


def ensure_data_dirs():
    """Create data directories if they don't exist."""
    DATA_DIR.mkdir(exist_ok=True)
    BACKUPS_DIR.mkdir(exist_ok=True)


# ──────────────────────── ASCII Banner ────────────────────────

BANNER_ART = r"""
 ██╗  ██╗ █████╗  ██████╗██╗  ██╗███████╗██╗███╗   ███╗    ██████╗ ██████╗  ██████╗ 
 ██║  ██║██╔══██╗██╔════╝██║ ██╔╝██╔════╝██║████╗ ████║    ██╔══██╗██╔══██╗██╔═══██╗
 ███████║███████║██║     █████╔╝ ███████╗██║██╔████╔██║    ██████╔╝██████╔╝██║   ██║
 ██╔══██║██╔══██║██║     ██╔═██╗ ╚════██║██║██║╚██╔╝██║    ██╔═══╝ ██╔══██╗██║   ██║
 ██║  ██║██║  ██║╚██████╗██║  ██╗███████║██║██║ ╚═╝ ██║    ██║     ██║  ██║╚██████╔╝
 ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝     ╚═╝    ╚═╝     ╚═╝  ╚═╝ ╚═════╝ 
"""

SUBTITLE = "⟐  S E N T I N E L   M A T R I X   S E C U R I T Y   S U I T E  ⟐"

MATRIX_CHARS = "ﾊﾐﾋｰｳｼﾅﾓﾆｻﾜﾂｵﾘｱﾎﾃﾏｹﾒｴｶｷﾑﾕﾗｾﾈｽﾀﾇﾍ01234567890ABCDEF"


def print_matrix_rain(lines=3):
    """Print a short matrix-style rain effect."""
    width = min(console.width, 90)
    for _ in range(lines):
        line = "".join(random.choice(MATRIX_CHARS) for _ in range(width))
        text = Text(line)
        for i in range(len(line)):
            brightness = random.choice(["green", "bright_green", "dark_green", "dim green"])
            text.stylize(brightness, i, i + 1)
        console.print(text, justify="center")
    console.print()


def print_banner(show_matrix=True):
    """Print the full HackSim Pro banner with matrix effect."""
    clear_screen()
    if show_matrix:
        print_matrix_rain(2)

    banner_text = Text(BANNER_ART)
    banner_text.stylize("bright_green")
    console.print(Align.center(banner_text))

    subtitle_text = Text(SUBTITLE)
    subtitle_text.stylize("bold bright_cyan")
    console.print(Align.center(subtitle_text))
    console.print()

    # Info bar
    info_parts = [
        Text("v2.0", style="bold bright_magenta"),
        Text(" │ ", style="dim white"),
        Text(f"Session: {datetime.now().strftime('%Y-%m-%d %H:%M')}", style="dim cyan"),
        Text(" │ ", style="dim white"),
        Text("Kali Linux", style="bold green"),
        Text(" │ ", style="dim white"),
        Text("LIVE MODE", style="bold bright_red"),
    ]
    info_line = Text()
    for part in info_parts:
        info_line.append_text(part)
    console.print(Align.center(info_line))
    console.print()


def print_module_banner(title, icon="⟐", description=None):
    """Print a module-specific banner inside a styled panel."""
    header = Text(f"  {icon}  {title}  {icon}  ", style="bold bright_white")
    content = Text()
    content.append_text(header)
    if description:
        content.append("\n")
        content.append(description, style="dim cyan")

    panel = Panel(
        Align.center(content),
        border_style="bright_cyan",
        box=box.DOUBLE_EDGE,
        padding=(1, 2),
    )
    console.print(panel)
    console.print()


# ──────────────────────── Output Helpers ────────────────────────

def print_success(msg):
    console.print(f"  [success]✔[/success] {msg}")

def print_error(msg):
    console.print(f"  [danger]✘[/danger] {msg}")

def print_warning(msg):
    console.print(f"  [warning]⚠[/warning] {msg}")

def print_info(msg):
    console.print(f"  [info]ℹ[/info] {msg}")

def print_highlight(msg):
    console.print(f"  [highlight]★[/highlight] {msg}")

def print_divider(title=None):
    if title:
        console.print(Rule(title, style="bright_cyan"))
    else:
        console.print(Rule(style="dim cyan"))

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def pause(msg="Press Enter to continue..."):
    console.print()
    console.input(f"  [muted]{msg}[/muted]")


# ──────────────────────── Menu Helpers ────────────────────────

def print_menu(options, title="Select an Option", back_text="Back to Main Menu"):
    """Render a styled menu with numbered options."""
    table = Table(
        show_header=False,
        box=box.ROUNDED,
        border_style="bright_cyan",
        padding=(0, 2),
        title=f"[bold bright_white]{title}[/bold bright_white]",
        title_justify="center",
    )
    table.add_column("Num", style="menu_num", width=4, justify="right")
    table.add_column("Option", style="menu_item")

    for i, opt in enumerate(options, 1):
        table.add_row(f"[{i}]", opt)
    table.add_row("[0]", f"[dim]{back_text}[/dim]")

    console.print()
    console.print(Align.center(table))
    console.print()


def get_menu_choice(max_val, prompt_text="Your choice"):
    """Get a validated integer menu choice from the user."""
    while True:
        try:
            choice = IntPrompt.ask(f"  [accent]{prompt_text}[/accent]")
            if 0 <= choice <= max_val:
                return choice
            print_warning(f"Please enter a number between 0 and {max_val}.")
        except (ValueError, KeyboardInterrupt):
            return 0


def make_results_table(title, columns, rows, col_styles=None):
    """Create a styled results table."""
    table = Table(
        title=f"[bold bright_white]{title}[/bold bright_white]",
        box=box.HEAVY_EDGE,
        border_style="bright_cyan",
        header_style="bold bright_white on rgb(30,30,80)",
        padding=(0, 1),
        show_lines=True,
    )
    for i, col in enumerate(columns):
        style = col_styles[i] if col_styles and i < len(col_styles) else "white"
        table.add_column(col, style=style, justify="center" if i == 0 else "left")
    for row in rows:
        table.add_row(*[str(x) for x in row])
    return table


# ──────────────────────── Session / XP Tracking ────────────────────────

def load_session():
    """Load or create user session data."""
    ensure_data_dirs()
    if SESSION_FILE.exists():
        try:
            return json.loads(SESSION_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {
        "username": "Operator",
        "xp": 0,
        "level": 1,
        "tools_used": {},
        "achievements": [],
        "sessions_count": 0,
        "first_session": datetime.now().isoformat(),
        "last_session": datetime.now().isoformat(),
    }


def save_session(session):
    """Persist session data."""
    ensure_data_dirs()
    session["last_session"] = datetime.now().isoformat()
    SESSION_FILE.write_text(json.dumps(session, indent=2), encoding="utf-8")


def add_xp(session, tool_name, amount=10):
    """Award XP and check for level-ups."""
    session["xp"] += amount
    session["tools_used"][tool_name] = session["tools_used"].get(tool_name, 0) + 1

    new_level = 1
    thresholds = [0, 50, 150, 300, 500, 800, 1200, 1800, 2500, 3500, 5000]
    for i, t in enumerate(thresholds):
        if session["xp"] >= t:
            new_level = i + 1

    if new_level > session["level"]:
        session["level"] = new_level
        console.print()
        console.print(Panel(
            Align.center(Text(f"⬆  LEVEL UP!  You are now Level {new_level}  ⬆", style="bold bright_yellow")),
            border_style="bright_yellow",
            box=box.DOUBLE,
        ))

    save_session(session)


def check_achievement(session, achievement_id, title, description):
    """Award an achievement if not already earned."""
    if achievement_id not in session.get("achievements", []):
        session.setdefault("achievements", []).append(achievement_id)
        console.print()
        console.print(Panel(
            Align.center(Text(f"🏆 Achievement Unlocked: {title}\n{description}", style="bold bright_magenta")),
            border_style="bright_magenta",
            box=box.DOUBLE,
        ))
        save_session(session)


def print_status_bar(session):
    """Print a compact status bar with user info."""
    level_names = {
        1: "Script Kiddie", 2: "Apprentice", 3: "Analyst",
        4: "Specialist", 5: "Expert", 6: "Senior Analyst",
        7: "Lead Engineer", 8: "Architect", 9: "Master",
        10: "Elite Operator", 11: "Legendary",
    }
    rank = level_names.get(session["level"], "Unknown")

    parts = [
        f"[bold bright_white]{session['username']}[/bold bright_white]",
        f"[bright_cyan]Lv.{session['level']}[/bright_cyan]",
        f"[bright_magenta]{rank}[/bright_magenta]",
        f"[bright_yellow]{session['xp']} XP[/bright_yellow]",
        f"[dim]🏆 {len(session.get('achievements', []))}[/dim]",
    ]
    bar = " │ ".join(parts)
    console.print(Panel(bar, border_style="dim cyan", box=box.HORIZONTALS, padding=(0, 1)))


# ──────────────────────── Animated Spinners ────────────────────────

def run_with_spinner(description, func, *args, **kwargs):
    """Run a function with an animated spinner."""
    result = None
    with Progress(
        SpinnerColumn("dots12", style="bright_cyan"),
        TextColumn("[bold bright_white]{task.description}"),
        transient=True,
        console=console,
    ) as progress:
        task = progress.add_task(description, total=None)
        result = func(*args, **kwargs)
        progress.update(task, completed=True)
    return result


def scan_progress(description, items, func):
    """Run a function over items with a progress bar."""
    results = []
    with Progress(
        SpinnerColumn("dots12", style="bright_cyan"),
        TextColumn("[bold]{task.description}"),
        BarColumn(bar_width=30, style="bright_cyan", complete_style="bright_green"),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(description, total=len(items))
        for item in items:
            results.append(func(item))
            progress.advance(task)
            time.sleep(0.03)
    return results
