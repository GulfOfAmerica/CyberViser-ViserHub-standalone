# Copyright (c) 2025 CyberViser. All Rights Reserved.
# Licensed under the CyberViser Proprietary License — see LICENSE for details.
"""
ClusterFuzzLite Integration — bridge between FuzzingSpecialist and CI/CD.

Generates Atheris / libFuzzer harnesses + ClusterFuzzLite configuration that
can be consumed directly by GitHub Actions workflows.
"""
from __future__ import annotations

import re
from pathlib import Path

_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")

# Default ClusterFuzzLite configuration
DEFAULT_CONFIG = {
    "language": "python",
    "fuzzing_engine": "atheris",
    "sanitizers": ["address", "undefined"],
    "auto_build": True,
    "coverage": True,
}


def _validate_module_name(target_module: str) -> str:
    cleaned = (target_module or "").strip()
    if not cleaned or not _MODULE_NAME_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid target module name: {target_module!r}")
    return cleaned


def write_clusterfuzzlite_config(
    config_dir: str | Path = ".clusterfuzzlite",
    overrides: dict | None = None,
) -> Path:
    """Write a config.yml for ClusterFuzzLite."""
    config = {**DEFAULT_CONFIG, **(overrides or {})}
    config_path = Path(config_dir)
    config_path.mkdir(parents=True, exist_ok=True)
    out = config_path / "config.yml"
    try:
        import yaml  # optional dep; deferred import

        rendered = yaml.safe_dump(config, sort_keys=False)
    except ImportError:
        lines: list[str] = []
        for k, v in config.items():
            if isinstance(v, bool):
                lines.append(f"{k}: {'true' if v else 'false'}")
            elif isinstance(v, list):
                lines.append(f"{k}:")
                for item in v:
                    lines.append(f"- {item}")
            else:
                lines.append(f"{k}: {v}")
        rendered = "\n".join(lines) + "\n"
    out.write_text(rendered, encoding="utf-8")
    return out


def generate_harness_code(target_module: str) -> str:
    """Return a minimal Atheris harness for *target_module*."""
    safe_module = _validate_module_name(target_module)
    return (
        "#!/usr/bin/env python3\n"
        '"""Auto-generated Atheris fuzz harness for '
        f'{safe_module}."""\n'
        "import atheris\n"
        "import sys\n\n\n"
        "def test_one_input(data: bytes) -> None:\n"
        f'    """Fuzz entry point for {safe_module}."""\n'
        "    fdp = atheris.FuzzedDataProvider(data)\n"
        "    text = fdp.ConsumeUnicodeNoSurrogates(256)\n"
        f"    # TODO: call into {safe_module} with 'text'\n\n\n"
        'if __name__ == "__main__":\n'
        "    atheris.Setup(sys.argv, test_one_input)\n"
        "    atheris.Fuzz()\n"
    )


def generate_clusterfuzzlite_harnesses(
    target_paths: list[str],
    output_dir: str | Path = "fuzz_targets",
) -> list[Path]:
    """Generate Atheris harness stubs for a list of Python modules."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for path in target_paths:
        p = Path(path)
        if ".." in p.parts:
            raise ValueError(f"Path traversal not allowed in target path: {path!r}")
        raw_stem = p.stem
        stem = _validate_module_name(raw_stem).replace(".", "_")
        harness = generate_harness_code(stem)
        dest = (out / f"fuzz_{stem}.py").resolve()
        if dest.parent != out.resolve():
            raise ValueError(f"Harness path escapes output_dir: {path!r}")
        dest.write_text(harness, encoding="utf-8")
        written.append(dest)
    return written
