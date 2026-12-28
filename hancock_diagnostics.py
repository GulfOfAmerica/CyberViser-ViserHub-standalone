#!/usr/bin/env python3
"""
Hancock / CyberViser ViserHub — Diagnostics & Module Inventory
Provides structured readiness checks, integration health, and hub inventory
with JSON and Markdown export support (safe secret handling: never prints keys).
"""
from __future__ import annotations

import importlib.util
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from hancock_constants import (
    FUZZ_MODES,
    OSS_FUZZ_BASE_IMAGES,
    SUPPORTED_FUZZERS,
    SUPPORTED_SANITIZERS,
)

AGENT_MODES = (
    "pentest",
    "soc",
    "auto",
    "code",
    "ciso",
    "sigma",
    "yara",
    "ioc",
    "fuzz",
)

CORE_PACKAGES = ("flask", "openai", "requests", "dotenv")
OPTIONAL_PACKAGES = ("yaml", "stix2", "libtaxii", "tqdm", "atheris")


def _module_available(module_name: str) -> bool:
    """Return True if a Python module can be imported without importing it."""
    return importlib.util.find_spec(module_name) is not None


def _safe_url_summary(raw_url: str) -> Dict[str, Any]:
    """Validate and summarize an endpoint URL without leaking credentials."""
    parsed = urlparse(raw_url or "")
    valid_scheme = parsed.scheme in ("http", "https")
    has_host = bool(parsed.netloc)
    safe_host = parsed.hostname or ""
    if parsed.port:
        safe_host = f"{safe_host}:{parsed.port}"
    return {
        "valid": valid_scheme and has_host,
        "scheme": parsed.scheme or None,
        "host": safe_host or None,
    }


def _discover_python_modules(directory: Path) -> List[str]:
    """List sorted non-dunder Python module names in a directory."""
    if not directory.is_dir():
        return []
    return sorted(
        p.stem
        for p in directory.glob("*.py")
        if not p.name.startswith("__")
    )


def discover_hub_inventory(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Discover CyberViser ViserHub modules, collectors, formatters, and fuzzers."""
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parent
    return {
        "modes": list(AGENT_MODES),
        "collectors": _discover_python_modules(root / "collectors"),
        "formatters": _discover_python_modules(root / "formatter"),
        "fuzzing": {
            "modes": list(FUZZ_MODES),
            "engines": list(SUPPORTED_FUZZERS),
            "sanitizers": list(SUPPORTED_SANITIZERS),
            "oss_fuzz_languages": sorted(OSS_FUZZ_BASE_IMAGES.keys()),
            "agent_present": (root / "fuzzing_agent").is_dir(),
        },
        "clients": sorted(
            p.name
            for p in (root / "clients").iterdir()
            if p.is_dir() and not p.name.startswith((".", "__"))
        )
        if (root / "clients").is_dir()
        else [],
    }


def collect_diagnostics(
    model: Optional[str] = None,
    backend: Optional[str] = None,
    repo_root: Optional[Path] = None,
    rate_limit: int = 30,
    rate_window_seconds: int = 60,
) -> Dict[str, Any]:
    """Collect structured readiness diagnostics for CyberViser ViserHub / Hancock."""
    active_backend = (backend or os.getenv("HANCOCK_LLM_BACKEND", "ollama")).strip().lower()
    ollama_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
    ollama_summary = _safe_url_summary(ollama_url)

    nvidia_key_set = bool(os.getenv("NVIDIA_API_KEY", "").strip())
    openai_key_set = bool(os.getenv("OPENAI_API_KEY", "").strip())
    api_auth_enabled = bool(os.getenv("HANCOCK_API_KEY", "").strip())
    slack_webhook_set = bool(os.getenv("SLACK_WEBHOOK_URL", "").strip())
    teams_webhook_set = bool(os.getenv("TEAMS_WEBHOOK_URL", "").strip())

    core_deps = {pkg: _module_available(pkg) for pkg in CORE_PACKAGES}
    optional_deps = {pkg: _module_available(pkg) for pkg in OPTIONAL_PACKAGES}

    warnings: List[str] = []
    errors: List[str] = []

    if active_backend not in ("ollama", "nvidia", "openai"):
        errors.append(f"Unsupported HANCOCK_LLM_BACKEND: {active_backend!r}")
    elif active_backend == "ollama" and not ollama_summary["valid"]:
        errors.append("OLLAMA_BASE_URL is not a valid http(s) URL")
    elif active_backend == "nvidia" and not nvidia_key_set:
        errors.append("NVIDIA_API_KEY is required when HANCOCK_LLM_BACKEND=nvidia")
    elif active_backend == "openai" and not openai_key_set:
        errors.append("OPENAI_API_KEY is required when HANCOCK_LLM_BACKEND=openai")

    for pkg, ok in core_deps.items():
        if not ok:
            errors.append(f"Missing core Python dependency: {pkg}")

    if not api_auth_enabled:
        warnings.append("HANCOCK_API_KEY is not set; REST API auth is disabled")

    status = "ready" if not errors else "degraded"

    return {
        "status": status,
        "ready": status == "ready",
        "agent": "Hancock",
        "company": "CyberViser",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "runtime": {
            "python_version": platform.python_version(),
            "platform": platform.system(),
            "executable": Path(sys.executable).name,
        },
        "backend": {
            "provider": active_backend,
            "model": model or os.getenv("HANCOCK_MODEL") or "hancock",
            "ollama_endpoint": ollama_summary,
            "nvidia_api_key_configured": nvidia_key_set,
            "openai_api_key_configured": openai_key_set,
        },
        "security": {
            "api_auth_enabled": api_auth_enabled,
            "rate_limit_requests": rate_limit,
            "rate_limit_window_seconds": rate_window_seconds,
        },
        "webhooks": {
            "slack_configured": slack_webhook_set,
            "teams_configured": teams_webhook_set,
        },
        "dependencies": {
            "core": core_deps,
            "optional": optional_deps,
        },
        "inventory": discover_hub_inventory(repo_root=repo_root),
        "warnings": warnings,
        "errors": errors,
    }


def render_diagnostics_markdown(report: Dict[str, Any]) -> str:
    """Render a diagnostics report as structured Markdown."""
    lines: List[str] = [
        "# CyberViser ViserHub — Hancock Diagnostics Report",
        "",
        f"- **Status:** `{report['status']}`",
        f"- **Timestamp:** `{report['timestamp']}`",
        f"- **Python:** `{report['runtime']['python_version']}` ({report['runtime']['platform']})",
        f"- **Backend:** `{report['backend']['provider']}` (model: `{report['backend']['model']}`)",
        f"- **API Auth Enabled:** `{report['security']['api_auth_enabled']}`",
        f"- **Rate Limit:** `{report['security']['rate_limit_requests']} req / "
        f"{report['security']['rate_limit_window_seconds']}s`",
        "",
        "## Dependencies",
        "",
        "| Package | Tier | Available |",
        "|---------|------|-----------|",
    ]
    for pkg, ok in report["dependencies"]["core"].items():
        lines.append(f"| `{pkg}` | core | {'yes' if ok else 'no'} |")
    for pkg, ok in report["dependencies"]["optional"].items():
        lines.append(f"| `{pkg}` | optional | {'yes' if ok else 'no'} |")

    inv = report["inventory"]
    lines.extend([
        "",
        "## Hub Inventory",
        "",
        f"- **Modes ({len(inv['modes'])}):** {', '.join(inv['modes'])}",
        f"- **Collectors ({len(inv['collectors'])}):** {', '.join(inv['collectors']) or 'none'}",
        f"- **Formatters ({len(inv['formatters'])}):** {', '.join(inv['formatters']) or 'none'}",
        f"- **Fuzz Engines ({len(inv['fuzzing']['engines'])}):** {', '.join(inv['fuzzing']['engines'])}",
        f"- **Clients ({len(inv['clients'])}):** {', '.join(inv['clients']) or 'none'}",
    ])

    if report["errors"]:
        lines.extend(["", "## Errors", ""])
        for err in report["errors"]:
            lines.append(f"- {err}")

    if report["warnings"]:
        lines.extend(["", "## Warnings", ""])
        for warn in report["warnings"]:
            lines.append(f"- {warn}")

    return "\n".join(lines) + "\n"


def render_diagnostics_text(report: Dict[str, Any]) -> str:
    """Render a concise plain-text summary for CLI output."""
    inv = report["inventory"]
    lines = [
        f"Hancock Diagnostics: {report['status'].upper()}",
        f"  Python:   {report['runtime']['python_version']} ({report['runtime']['platform']})",
        f"  Backend:  {report['backend']['provider']} (model={report['backend']['model']})",
        f"  API Auth: {'enabled' if report['security']['api_auth_enabled'] else 'disabled'}",
        f"  Inventory: {len(inv['modes'])} modes, {len(inv['collectors'])} collectors, "
        f"{len(inv['formatters'])} formatters, {len(inv['fuzzing']['engines'])} fuzzers",
    ]
    for err in report["errors"]:
        lines.append(f"  [ERROR] {err}")
    for warn in report["warnings"]:
        lines.append(f"  [WARN]  {warn}")
    return "\n".join(lines) + "\n"
