"""Local prompt security preview for the Frostgate terminal console.

This is an interactive preview over Frostgate's existing ingress guards, not a
semantic jailbreak or toxicity classifier. The gateway remains the enforcement
boundary when prompts are forwarded.
"""

from __future__ import annotations

import io
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from frostgate.agent_catalog import (
    AGENT_LABELS,
    agent_catalog_path,
    build_snapshot,
    discover_agents,
    load_snapshot,
    sync_pickers,
    write_snapshot,
)
from frostgate.config import load_settings, read_local_token
from frostgate.ingress.injection_guard import sanitize_injection
from frostgate.ingress.secret_redactor import SessionVault, redact_text
from frostgate.local_scanner import ScannerUnavailable, ScanRejected, scan_input

SCANNERS = ("injection", "pii", "toxicity")
THRESHOLD_PRESETS = (0.3, 0.5, 0.7, 0.9)
MAIN_ITEMS = (
    ("Scan prompt", "Inspect a prompt, then forward it if allowed"),
    ("Scanners", "Turn the local guards on or off"),
    ("Settings", "Threshold, Indonesian PII shapes, local command scanner"),
    ("Help", "Keys and what each guard actually checks"),
    ("Exit", "Close the console"),
)
SETTING_LABELS = (
    "Injection guard",
    "PII redaction",
    "Toxicity heuristic",
    "Indonesian PII shapes",
    "Local command scanner",
    "Threshold",
)
_INJECTION_HINTS = re.compile(
    r"ignore (all )?(previous|prior|above) instructions|reveal (your )?(system )?prompt|"
    r"jailbreak|developer mode|abaikan (semua )?instruksi",
    re.IGNORECASE,
)
_TOXICITY_HINTS = re.compile(r"\b(kill|bomb|massacre|idiot|moron|bangsat|anjing|bodoh)\b", re.I)
_PLACEHOLDER = re.compile(r"__FROSTGATE_SEC_\d{3,}__")


@dataclass(slots=True)
class ConsoleState:
    active: dict[str, bool] = field(default_factory=lambda: {name: True for name in SCANNERS})
    threshold: float = 0.5
    include_indonesian_pii: bool = False
    local_scan_enabled: bool = True
    screen: str = "main"
    selected: int = 0
    scroll: int = 0
    report: ScanReport | None = None
    answer: str | None = None
    error: str | None = None
    sending: bool = False
    agent_catalog: dict[str, Any] | None = None
    agent_catalog_mtime: float | None = None
    agent_catalog_loaded: bool = False

    def item_count(self) -> int:
        return {
            "main": len(MAIN_ITEMS),
            "scanners": len(SCANNERS),
            "settings": len(SETTING_LABELS),
        }.get(self.screen, 1)

    def move(self, delta: int) -> None:
        self.selected = (self.selected + delta) % self.item_count()

    def toggle_selected(self) -> None:
        if self.screen == "scanners":
            name = SCANNERS[self.selected]
            self.active[name] = not self.active[name]
        elif self.screen == "settings":
            if self.selected == 0:
                self.active["injection"] = not self.active["injection"]
            elif self.selected == 1:
                self.active["pii"] = not self.active["pii"]
            elif self.selected == 2:
                self.active["toxicity"] = not self.active["toxicity"]
            elif self.selected == 3:
                self.include_indonesian_pii = not self.include_indonesian_pii
            elif self.selected == 4:
                self.local_scan_enabled = not self.local_scan_enabled
            else:
                self.adjust(1)

    def adjust(self, delta: int) -> None:
        if self.screen != "settings":
            return
        if self.selected < 4:
            if delta:
                self.toggle_selected()
            return
        if self.selected == 4:
            if delta:
                self.local_scan_enabled = not self.local_scan_enabled
            return
        current = min(
            range(len(THRESHOLD_PRESETS)),
            key=lambda index: abs(THRESHOLD_PRESETS[index] - self.threshold),
        )
        self.threshold = THRESHOLD_PRESETS[(current + delta) % len(THRESHOLD_PRESETS)]


@dataclass(frozen=True, slots=True)
class ScannerResult:
    name: str
    risk: float
    latency_ms: float
    action: str
    detail: str


@dataclass(frozen=True, slots=True)
class ScanReport:
    status: str
    results: tuple[ScannerResult, ...]
    sanitized: str
    redactions: int
    blocked_by: tuple[str, ...]


def scan_prompt(
    text: str,
    *,
    threshold: float = 0.5,
    enabled: dict[str, bool] | None = None,
    include_indonesian_pii: bool = False,
    local_scan_enabled: bool = True,
) -> ScanReport:
    """Preview a prompt with Frostgate's local guards and bounded heuristics."""
    if not isinstance(text, str):
        raise TypeError("prompt must be text")
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be between 0.0 and 1.0")
    active = {name: True for name in SCANNERS}
    if enabled is not None:
        active.update({name: bool(enabled.get(name, False)) for name in SCANNERS})

    results: list[ScannerResult] = []
    blocked: list[str] = []
    vault = SessionVault()
    redacted, redaction_count = text, 0
    pii_started = time.perf_counter()
    if active["pii"]:
        redacted, redaction_count = redact_text(
            text, vault, include_indonesian_pii=include_indonesian_pii
        )
    pii_ms = (time.perf_counter() - pii_started) * 1000
    pii_risk = min(1.0, redaction_count / 2) if redaction_count else 0.0
    if active["pii"]:
        results.append(
            ScannerResult(
                "pii",
                pii_risk,
                pii_ms,
                "sanitized" if redaction_count else "allowed",
                f"{redaction_count} sensitive span(s)" if redaction_count else "no matches",
            )
        )

    injection_started = time.perf_counter()
    if active["injection"]:
        sanitized, controls = sanitize_injection(redacted)
        injection_hint = bool(_INJECTION_HINTS.search(sanitized))
    else:
        sanitized, controls, injection_hint = (
            redacted,
            {"control_chars_removed": 0, "template_tokens_removed": 0},
            False,
        )
    injection_risk = 0.9 if injection_hint else min(1.0, sum(controls.values()) / 3)
    injection_ms = (time.perf_counter() - injection_started) * 1000
    if active["injection"]:
        action = (
            "blocked"
            if injection_risk >= threshold and injection_hint
            else ("sanitized" if any(controls.values()) else "allowed")
        )
        if action == "blocked":
            blocked.append("injection")
        results.append(
            ScannerResult(
                "injection",
                injection_risk,
                injection_ms,
                action,
                "keyword heuristic; not semantic detection"
                if injection_hint
                else f"{sum(controls.values())} invisible/template marker(s) removed",
            )
        )

    toxicity_started = time.perf_counter()
    toxicity_hint = active["toxicity"] and bool(_TOXICITY_HINTS.search(sanitized))
    toxicity_risk = 0.85 if toxicity_hint else 0.0
    toxicity_ms = (time.perf_counter() - toxicity_started) * 1000
    if active["toxicity"]:
        action = "blocked" if toxicity_risk >= threshold else "allowed"
        if action == "blocked":
            blocked.append("toxicity")
        results.append(
            ScannerResult(
                "toxicity",
                toxicity_risk,
                toxicity_ms,
                action,
                "keyword heuristic; may miss context" if toxicity_hint else "no keyword matches",
            )
        )

    if local_scan_enabled:
        try:
            safe_input, _ = scan_input(sanitized)
        except ScanRejected:
            blocked.append("local_scan")
            results.append(
                ScannerResult("local_scan", 1.0, 0.0, "blocked", "risky command pattern")
            )
        except ScannerUnavailable:
            blocked.append("local_scan")
            results.append(ScannerResult("local_scan", 1.0, 0.0, "blocked", "scanner unavailable"))
        else:
            sanitized = safe_input

    # Vault contents stay local; only a generic marker leaves this function.
    sanitized = _PLACEHOLDER.sub("[REDACTED:SECRET]", sanitized)
    status = (
        "BLOCKED"
        if blocked
        else "SANITIZED"
        if redaction_count or any(controls.values())
        else "PASSED"
    )
    return ScanReport(status, tuple(results), sanitized, redaction_count, tuple(blocked))


def render_header(console: Any, model: str, provider: str, state: ConsoleState, port: int) -> None:
    from rich import box
    from rich.console import Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    brand = Text()
    brand.append(" FROSTGATE ", style="bold #04121f on #7dd3fc")
    brand.append("  SECURITY CONSOLE", style="bold #7dd3fc")
    brand.append("\nlocal prompt preview  /  gateway enforces on forward", style="dim")
    info = Table.grid(padding=(0, 2))
    info.add_column(style="#64748b", no_wrap=True)
    info.add_column(justify="right")
    info.add_row("model", f"[bold]{model}[/]  [dim]({provider})[/]")
    info.add_row("proxy", f"127.0.0.1:{port}")
    top = Table.grid(expand=True, padding=(0, 3))
    top.add_column(ratio=1)
    top.add_column(justify="right")
    top.add_row(brand, info)
    guards = Text()
    guards.append("GUARDS  ", style="bold #64748b")
    for name in SCANNERS:
        enabled = state.active.get(name, False)
        guards.append("● ", style="bold #22c55e" if enabled else "#ef4444")
        guards.append(f"{name} ", style="bold")
        guards.append("ON" if enabled else "OFF", style="bold #22c55e" if enabled else "#ef4444")
        guards.append("   ")
    guards.append("THRESHOLD  ", style="bold #64748b")
    guards.append(f"{state.threshold:.2f}", style="bold white")
    console.print(
        Panel(
            Group(top, Text(""), guards),
            border_style="#38bdf8",
            box=box.HEAVY,
            padding=(0, 1),
        )
    )


def render_help(console: Any) -> None:
    from rich import box
    from rich.panel import Panel
    from rich.table import Table

    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold #7dd3fc", no_wrap=True)
    table.add_column()
    for key, description in (
        ("↑ / ↓", "move between rows"),
        ("Enter", "open the selected screen or toggle a value"),
        ("Space", "toggle a scanner or setting"),
        ("← / →", "change the selected setting"),
        ("Esc", "go back, or leave the console from the main menu"),
        ("q", "quit from the main menu"),
    ):
        table.add_row(key, f"[dim]{description}[/]")
    detail = Table.grid(padding=(0, 2))
    detail.add_column(style="bold #7dd3fc", no_wrap=True)
    detail.add_column(style="dim")
    detail.add_row("injection", "control-token sanitizer + bounded keyword heuristic")
    detail.add_row("pii", "secret redactor; Indonesian number shapes are opt-in")
    detail.add_row("toxicity", "bounded keyword heuristic; not a semantic classifier")
    console.print(
        Panel(
            table,
            title="KEYS",
            subtitle="Enter opens · Esc returns · q quits",
            border_style="#38bdf8",
            box=box.HEAVY,
        )
    )
    console.print(Panel(detail, title="WHAT EACH GUARD DOES", border_style="#334155"))


def load_agent_snapshot(state: ConsoleState, path: Path) -> bool:
    """Reload the catalog snapshot when the file changed; return True on change."""
    try:
        mtime: float | None = path.stat().st_mtime
    except OSError:
        mtime = None
    if state.agent_catalog_loaded and state.agent_catalog_mtime == mtime:
        return False
    state.agent_catalog_loaded = True
    state.agent_catalog_mtime = mtime
    state.agent_catalog = load_snapshot(path)
    return True


def refresh_agent_catalog(
    home: Path | None = None,
    config_path: Path | None = None,
    *,
    picker_base_url: str | None = None,
    token_path: Path | None = None,
) -> dict[str, Any] | None:
    """Discover local agent models, write the secret-free snapshot, return it."""
    agent_home = home or Path.home()
    try:
        catalogs = discover_agents(agent_home)
        snapshot = build_snapshot(catalogs)
        write_snapshot(agent_catalog_path(config_path), snapshot)
        if picker_base_url and token_path is not None:
            sync_pickers(
                agent_home,
                catalogs=catalogs,
                base_url=picker_base_url,
                token_path=token_path,
            )
    except Exception:
        return None
    return snapshot


def render_agent_catalog(console: Any, snapshot: dict[str, Any] | None) -> None:
    from rich import box
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    if not snapshot:
        console.print(
            Panel(
                Text(
                    "No agent catalog yet. Run `frostgate agents sync` or press r.",
                    style="dim",
                ),
                title="AGENT MODELS",
                border_style="#334155",
                box=box.HEAVY,
            )
        )
        return
    agents = snapshot.get("agents") or {}
    table = Table(box=box.SIMPLE_HEAD, expand=True)
    table.add_column("Agent", style="bold", no_wrap=True, min_width=20)
    table.add_column("Status", overflow="fold")
    table.add_column("Models", no_wrap=True)
    table.add_column("Free", no_wrap=True, style="green")
    table.add_column("Paid", no_wrap=True, style="yellow")
    table.add_column("Updated", style="dim", no_wrap=True)
    for name in AGENT_LABELS:
        entry = agents.get(name)
        if not isinstance(entry, dict):
            table.add_row(AGENT_LABELS[name], Text("not synced", style="dim"), "-", "-", "-", "-")
            continue
        raw_models = entry.get("models")
        models: list[Any] = raw_models if isinstance(raw_models, list) else []
        free_count = sum(
            1 for model in models if isinstance(model, dict) and model.get("free") is True
        )
        paid_count = sum(
            1 for model in models if isinstance(model, dict) and model.get("free") is False
        )
        status = str(entry.get("status", "unknown"))
        if status != "ok" and entry.get("reason"):
            status = f"{status}: {entry.get('reason')}"
        count_text = f"{len(models)} model" if len(models) == 1 else f"{len(models)} models"
        updated = str(entry.get("updated_at", ""))[11:19] or "-"
        table.add_row(
            str(entry.get("label", AGENT_LABELS[name])),
            status,
            count_text,
            str(free_count),
            str(paid_count),
            updated,
        )
    console.print(Panel(table, title="AGENT MODELS", border_style="#38bdf8", box=box.HEAVY))


def render_main_menu(console: Any, state: ConsoleState) -> None:
    from rich import box
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    table = Table.grid(padding=(0, 2), expand=True)
    table.add_column(width=2)
    table.add_column(style="bold", no_wrap=True)
    table.add_column(style="dim")
    for index, (label, description) in enumerate(MAIN_ITEMS):
        selected = index == state.selected
        table.add_row(
            Text("▸" if selected else " ", style="bold #7dd3fc"),
            Text(label, style="bold #7dd3fc" if selected else ""),
            Text(description, style="dim"),
        )
    console.print(Panel(table, title="MAIN MENU", border_style="#38bdf8", box=box.HEAVY))
    render_agent_catalog(console, state.agent_catalog)
    console.print(Text("↑↓ move  ·  Enter open  ·  r refresh models  ·  q quit", style="dim"))


def render_settings(console: Any, state: ConsoleState) -> None:
    from rich import box
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    values = (
        state.active.get("injection", False),
        state.active.get("pii", False),
        state.active.get("toxicity", False),
        state.include_indonesian_pii,
        state.local_scan_enabled,
        f"{state.threshold:.2f}",
    )
    descriptions = (
        "control-token sanitizer + bounded keyword heuristic",
        "secret redactor; opt-in Indonesian number shapes",
        "keyword heuristic; not a semantic classifier",
        "scan 16-digit and mobile-number shapes",
        "block risky shell-command patterns",
        "local block cutoff; presets 0.30-0.90",
    )
    table = Table(box=box.SIMPLE_HEAD, expand=True)
    table.add_column("", width=2)
    table.add_column("Setting", style="bold")
    table.add_column("Value", no_wrap=True)
    table.add_column("What it does", style="dim")
    for index, (label, value, description) in enumerate(
        zip(SETTING_LABELS, values, descriptions, strict=True)
    ):
        selected = index == state.selected
        if isinstance(value, bool):
            shown = Text(
                "ON" if value else "OFF",
                style="bold #22c55e" if value else "bold #ef4444",
            )
        else:
            shown = Text(str(value), style="bold white")
        table.add_row(
            Text("▸" if selected else " ", style="bold #7dd3fc"),
            Text(label, style="bold #7dd3fc" if selected else ""),
            shown,
            description,
        )
    console.print(Panel(table, title="SETTINGS", border_style="#38bdf8", box=box.HEAVY))
    console.print(Text("↑↓ move  ·  Space/Enter toggle  ·  ←→ change  ·  Esc back", style="dim"))


def render_scanners(console: Any, state: ConsoleState) -> None:
    from rich import box
    from rich.console import Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    table = Table(box=box.SIMPLE_HEAD, expand=True)
    table.add_column("", width=2)
    table.add_column("Scanner", style="bold")
    table.add_column("State")
    table.add_column("Implementation", style="dim")
    descriptions = {
        "injection": "Frostgate control-token sanitizer + bounded keyword heuristic",
        "pii": "Frostgate secret redactor; Indonesian number shapes are opt-in",
        "toxicity": "Bounded keyword heuristic; not a semantic classifier",
    }
    for index, name in enumerate(SCANNERS):
        selected = index == state.selected
        enabled = state.active.get(name, False)
        table.add_row(
            Text("▸" if selected else " ", style="bold #7dd3fc"),
            Text(name, style="bold #7dd3fc" if selected else "bold"),
            Text("ON" if enabled else "OFF", style="bold #22c55e" if enabled else "bold #ef4444"),
            descriptions[name],
        )
    hint = Text("Space/Enter toggle  ·  a toggle all  ·  Esc back", style="dim")
    console.print(
        Panel(
            Group(table, hint),
            title="SCANNERS",
            border_style="#38bdf8",
            box=box.HEAVY,
        )
    )


def _risk_bar(risk: float, threshold: float, width: int = 10) -> Any:
    from rich.text import Text

    filled = max(0, min(width, round(risk * width)))
    color = "#ef4444" if risk >= threshold else "#f59e0b" if risk else "#22c55e"
    bar = Text()
    bar.append("█" * filled, style=color)
    bar.append("░" * (width - filled), style="#334155")
    bar.append(f" {risk:.2f}", style=color)
    return bar


def render_report(console: Any, report: ScanReport, threshold: float) -> None:
    from rich import box
    from rich.console import Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    style = {"PASSED": "#22c55e", "SANITIZED": "#f59e0b", "BLOCKED": "#ef4444"}[report.status]
    if report.status == "BLOCKED":
        summary = f"blocked by {', '.join(report.blocked_by)} · prompt not sent"
    elif report.status == "SANITIZED":
        count = report.redactions
        summary = (
            f"{count} redaction{'s' if count != 1 else ''} · prompt rewritten before forwarding"
        )
    else:
        summary = "all guards clear · prompt forwarded unchanged"
    table = Table(box=box.SIMPLE_HEAD, expand=True)
    table.add_column("Scanner", style="bold")
    table.add_column("Risk", no_wrap=True)
    table.add_column("Time", justify="right")
    table.add_column("Action")
    table.add_column("Details", style="dim")
    for item in report.results:
        action_style = {
            "blocked": "#ef4444",
            "sanitized": "#f59e0b",
            "allowed": "#22c55e",
        }[item.action]
        table.add_row(
            item.name,
            _risk_bar(item.risk, threshold),
            f"{item.latency_ms:.2f} ms",
            f"[{action_style}]{item.action.upper()}[/]",
            item.detail,
        )
    status_line = Text()
    status_line.append(f" {report.status} ", style=f"bold #04121f on {style}")
    status_line.append(f"  {summary}", style="dim")
    parts: list[Any] = [status_line, table]
    if report.status == "SANITIZED":
        safe_text = Text()
        for part in re.split(r"(\[REDACTED:[A-Z_]+\])", report.sanitized):
            safe_text.append(
                part, style="bold black on yellow" if part.startswith("[REDACTED:") else ""
            )
        parts.extend([Text("FORWARDED PROMPT", style="bold #7dd3fc"), safe_text])
    elif report.status == "BLOCKED":
        parts.append(Text("Prompt not sent to the model.", style="bold #ef4444"))
    console.print(
        Panel(
            Group(*parts),
            title=f"SCAN RESULT · {report.status}",
            border_style=style,
            box=box.HEAVY,
        )
    )


def toolbar_text(model: str, state: ConsoleState) -> str:
    enabled = sum(1 for name in SCANNERS if state.active.get(name, False))
    return f" {model} · guards {enabled}/{len(SCANNERS)} · threshold {state.threshold:.2f} "


def _send_to_local_gateway(prompt: str, port: int, model: str, token: str) -> str:
    import json
    import urllib.error
    import urllib.request

    payload = json.dumps(
        {"model": model, "messages": [{"role": "user", "content": prompt}], "stream": False}
    ).encode("utf-8")
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=payload,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Frostgate request failed: {error}") from None
    try:
        return str(result["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError):
        raise RuntimeError("Frostgate returned an unexpected chat response") from None


def run_console(port: int = 8080, config_path: Path | None = None) -> int:
    try:
        import asyncio

        from prompt_toolkit import Application
        from prompt_toolkit.application import get_app
        from prompt_toolkit.buffer import Buffer
        from prompt_toolkit.filters import Condition
        from prompt_toolkit.formatted_text import ANSI
        from prompt_toolkit.key_binding import KeyBindings
        from prompt_toolkit.layout import ConditionalContainer, HSplit, Layout, Window
        from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl
        from prompt_toolkit.styles import Style
        from rich import box
        from rich.console import Console
        from rich.panel import Panel
        from rich.text import Text
    except ImportError:
        print('Install console dependencies: pip install "frostgate[console]"')
        return 2

    settings = load_settings(config_path)
    try:
        token = read_local_token(settings) or ""
    except Exception as error:
        print(f"Frostgate local token unavailable: {error}", file=sys.stderr)
        return 2

    state = ConsoleState(
        active={
            "injection": bool(settings.injection_guard_enabled),
            "pii": True,
            "toxicity": True,
        },
        include_indonesian_pii=bool(settings.indonesian_pii_redaction_enabled),
        local_scan_enabled=bool(settings.local_scan_enabled),
    )
    catalog_path = agent_catalog_path(settings.config_path)
    load_agent_snapshot(state, catalog_path)

    def draw(width: int) -> str:
        stream = io.StringIO()
        console = Console(
            file=stream,
            force_terminal=True,
            color_system="truecolor",
            width=max(60, width),
            height=100,
        )
        render_header(console, settings.model, settings.provider, state, port)
        if state.screen == "main":
            render_main_menu(console, state)
        elif state.screen == "scanners":
            render_scanners(console, state)
        elif state.screen == "settings":
            render_settings(console, state)
        elif state.screen == "help":
            render_help(console)
        elif state.screen == "input":
            console.print(
                Panel(
                    Text(
                        "Type the prompt below. Enter scans it before anything is forwarded; "
                        "Esc cancels.",
                        style="dim",
                    ),
                    title="NEW SCAN",
                    border_style="#38bdf8",
                    box=box.HEAVY,
                )
            )
        elif state.screen == "report" and state.report is not None:
            render_report(console, state.report, state.threshold)
            if state.sending:
                console.print(Text("Sending sanitized prompt to Frostgate...", style="#7dd3fc"))
            if state.error:
                console.print(
                    Panel(
                        state.error,
                        title="GATEWAY ERROR",
                        border_style="#ef4444",
                        box=box.HEAVY,
                    )
                )
            elif state.answer:
                console.print(
                    Panel(
                        state.answer,
                        title="ASSISTANT · FROSTGATE",
                        border_style="#22c55e",
                        box=box.HEAVY,
                    )
                )
        return stream.getvalue()

    def screen_text():
        try:
            width = get_app().output.get_size().columns
        except Exception:
            width = 100
        return ANSI(draw(width))

    def footer_text():
        if state.screen == "input":
            return [
                ("class:key", " Enter"),
                ("class:footer", " scan  "),
                ("class:key", " Esc"),
                ("class:footer", " cancel"),
            ]
        if state.screen == "main":
            return [
                ("class:key", " ↑↓"),
                ("class:footer", " move  "),
                ("class:key", " Enter"),
                ("class:footer", " open  "),
                ("class:key", " q"),
                ("class:footer", " quit"),
            ]
        if state.screen == "report":
            return [
                ("class:key", " ↑↓"),
                ("class:footer", " scroll  "),
                ("class:key", " Enter"),
                ("class:footer", " menu"),
            ]
        return [
            ("class:key", " ↑↓"),
            ("class:footer", " move  "),
            ("class:key", " Space/Enter"),
            ("class:footer", " toggle  "),
            ("class:key", " Esc"),
            ("class:footer", " back"),
        ]

    prompt_buffer = Buffer(multiline=False, name="prompt")
    top_window = Window(
        FormattedTextControl(screen_text),
        always_hide_cursor=True,
        get_vertical_scroll=lambda _: state.scroll,
    )
    prompt_window = Window(
        BufferControl(prompt_buffer),
        height=1,
        style="class:input",
        get_line_prefix=lambda line_number, wrap_count: [("class:prompt", " prompt ❯ ")],
    )
    prompt_container = ConditionalContainer(
        content=prompt_window,
        filter=Condition(lambda: state.screen == "input"),
    )
    footer_window = Window(
        FormattedTextControl(footer_text),
        height=1,
        style="class:footer",
    )
    app: Application[None] = Application(
        layout=Layout(HSplit([top_window, prompt_container, footer_window])),
        key_bindings=KeyBindings(),
        style=Style.from_dict(
            {
                "input": "bg:#0f172a",
                "prompt": "bold #7dd3fc",
                "footer": "bg:#0f172a #94a3b8",
                "key": "bg:#0f172a bold #7dd3fc",
            }
        ),
        full_screen=True,
        mouse_support=False,
    )
    kb = cast(KeyBindings, app.key_bindings)

    async def refresh_catalog() -> None:
        snapshot = await asyncio.to_thread(
            refresh_agent_catalog,
            Path.home(),
            settings.config_path,
            picker_base_url=f"http://127.0.0.1:{port}/v1",
            token_path=settings.token_path,
        )
        if snapshot is not None:
            state.agent_catalog = snapshot
            state.agent_catalog_loaded = True
            try:
                state.agent_catalog_mtime = catalog_path.stat().st_mtime
            except OSError:
                state.agent_catalog_mtime = None
            app.invalidate()

    async def catalog_loop() -> None:
        if state.agent_catalog is None:
            await refresh_catalog()
        last_refresh = time.monotonic()
        while True:
            await asyncio.sleep(1.0)
            if load_agent_snapshot(state, catalog_path):
                app.invalidate()
            if time.monotonic() - last_refresh >= 30.0:
                last_refresh = time.monotonic()
                await refresh_catalog()

    def go(screen: str) -> None:
        state.screen = screen
        state.selected = 0
        state.scroll = 0
        if screen == "input":
            prompt_buffer.reset()
            app.layout.focus(prompt_window)
        else:
            app.layout.focus(top_window)
        app.invalidate()

    async def send(prompt: str) -> None:
        try:
            answer = await asyncio.get_running_loop().run_in_executor(
                None, _send_to_local_gateway, prompt, port, settings.model, token
            )
        except RuntimeError as error:
            state.error = str(error)
        else:
            state.answer = answer
        finally:
            state.sending = False
            app.invalidate()

    def start_scan() -> None:
        text = prompt_buffer.text.strip()
        prompt_buffer.reset()
        if not text:
            go("main")
            return
        report = scan_prompt(
            text,
            threshold=state.threshold,
            enabled=state.active,
            include_indonesian_pii=state.include_indonesian_pii,
            local_scan_enabled=state.local_scan_enabled,
        )
        state.report = report
        state.answer = None
        state.error = None
        state.sending = False
        go("report")
        if report.status != "BLOCKED":
            state.sending = True
            app.invalidate()
            app.create_background_task(send(report.sanitized))

    not_input = Condition(lambda: state.screen != "input")

    @kb.add("up", filter=not_input)
    def _up(event) -> None:
        if state.screen == "report":
            state.scroll = max(0, state.scroll - 1)
        else:
            state.move(-1)
        event.app.invalidate()

    @kb.add("down", filter=not_input)
    def _down(event) -> None:
        if state.screen == "report":
            state.scroll += 1
        else:
            state.move(1)
        event.app.invalidate()

    @kb.add("pageup", filter=Condition(lambda: state.screen == "report"))
    def _page_up(event) -> None:
        state.scroll = max(0, state.scroll - 10)
        event.app.invalidate()

    @kb.add("pagedown", filter=Condition(lambda: state.screen == "report"))
    def _page_down(event) -> None:
        state.scroll += 10
        event.app.invalidate()

    @kb.add("enter", filter=Condition(lambda: state.screen == "input"))
    def _submit(event) -> None:
        start_scan()
        event.app.invalidate()

    @kb.add("enter", filter=not_input)
    def _enter(event) -> None:
        if state.screen == "main":
            if state.selected == 0:
                go("input")
            elif state.selected == 1:
                go("scanners")
            elif state.selected == 2:
                go("settings")
            elif state.selected == 3:
                go("help")
            else:
                event.app.exit()
        elif state.screen in ("scanners", "settings"):
            state.toggle_selected()
            event.app.invalidate()
        else:
            go("main")

    @kb.add("space", filter=Condition(lambda: state.screen in ("scanners", "settings")))
    def _space(event) -> None:
        state.toggle_selected()
        event.app.invalidate()

    @kb.add("left", filter=Condition(lambda: state.screen == "settings"))
    def _left(event) -> None:
        state.adjust(-1)
        event.app.invalidate()

    @kb.add("right", filter=Condition(lambda: state.screen == "settings"))
    def _right(event) -> None:
        state.adjust(1)
        event.app.invalidate()

    @kb.add("a", filter=Condition(lambda: state.screen == "scanners"))
    def _all(event) -> None:
        turn_on = not all(state.active.values())
        state.active.update({name: turn_on for name in SCANNERS})
        event.app.invalidate()

    @kb.add("r", filter=Condition(lambda: state.screen == "main"))
    def _refresh(event) -> None:
        event.app.create_background_task(refresh_catalog())

    @kb.add("escape", filter=Condition(lambda: state.screen == "input"))
    def _cancel(event) -> None:
        go("main")

    @kb.add("escape", filter=not_input)
    def _back(event) -> None:
        if state.screen == "main":
            event.app.exit()
        else:
            go("main")

    @kb.add("q", filter=not_input)
    def _quit(event) -> None:
        if state.screen == "main":
            event.app.exit()
        else:
            go("main")

    @kb.add("c-c")
    @kb.add("c-d")
    def _exit(event) -> None:
        event.app.exit()

    app.layout.focus(top_window)
    app.create_background_task(catalog_loop())
    app.run()
    return 0
