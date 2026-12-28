"""Unit tests for ClusterFuzzLite integration and HancockClient edge cases."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from fuzzing_agent.specialists.clusterfuzz_integration import (
    DEFAULT_CONFIG,
    generate_clusterfuzzlite_harnesses,
    generate_harness_code,
    write_clusterfuzzlite_config,
)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "clients", "python"))


def test_write_clusterfuzzlite_config_defaults_and_overrides(tmp_path: Path):
    cfg_path = write_clusterfuzzlite_config(tmp_path / ".cfl", overrides={"coverage": False})
    assert cfg_path.exists()
    text = cfg_path.read_text(encoding="utf-8")
    assert f"language: {DEFAULT_CONFIG['language']}" in text
    assert "coverage: false" in text


def test_generate_harness_code_compiles_and_rejects_bad_modules():
    code = generate_harness_code("hancock_agent")
    compile(code, "fuzz_hancock_agent.py", "exec")

    for bad in ["", "   ", "../evil", 'foo"""bar', "bad\nname", "123invalid"]:
        with pytest.raises(ValueError):
            generate_harness_code(bad)


def test_generate_clusterfuzzlite_harnesses_writes_valid_python(tmp_path: Path):
    written = generate_clusterfuzzlite_harnesses(
        ["hancock_agent.py", "collectors/nvd_collector.py"],
        output_dir=tmp_path / "fuzz_targets",
    )
    assert len(written) == 2
    for path in written:
        assert path.exists()
        compile(path.read_text(encoding="utf-8"), str(path), "exec")

    with pytest.raises(ValueError):
        generate_clusterfuzzlite_harnesses(["../escape.py"], output_dir=tmp_path / "fuzz_targets")


def test_hancock_client_handles_empty_choices_and_whitespace_key(monkeypatch):
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    mock_openai = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices = []
    mock_openai.return_value.chat.completions.create.return_value = mock_resp

    with patch("hancock_client.OpenAI", mock_openai):
        from hancock_client import HancockClient

        with pytest.raises(ValueError):
            HancockClient(api_key="   ")

        client = HancockClient(api_key="nvapi-test-key")
        assert client.ask("hello") == ""
