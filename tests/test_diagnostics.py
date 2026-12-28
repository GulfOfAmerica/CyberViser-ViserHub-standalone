"""Tests for CyberViser ViserHub diagnostics, /v1/readiness, headers, and --doctor CLI."""
import json
import sys
from unittest.mock import MagicMock, patch

import pytest

import hancock_agent
from hancock_diagnostics import (
    collect_diagnostics,
    discover_hub_inventory,
    render_diagnostics_markdown,
    render_diagnostics_text,
)


@pytest.fixture
def client():
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices[0].message.content = "ok"
    mock_client.chat.completions.create.return_value = mock_resp
    app = hancock_agent.build_app(mock_client, "hancock-test")
    app.testing = True
    return app.test_client()


class TestCollectDiagnostics:
    def test_default_ollama_ready(self, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        monkeypatch.delenv("HANCOCK_API_KEY", raising=False)
        report = collect_diagnostics(model="hancock")
        assert report["status"] == "ready"
        assert report["ready"] is True
        assert report["backend"]["provider"] == "ollama"
        assert report["backend"]["ollama_endpoint"]["valid"] is True
        assert report["security"]["api_auth_enabled"] is False
        assert any("HANCOCK_API_KEY" in w for w in report["warnings"])

    def test_nvidia_missing_key_degraded(self, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "nvidia")
        monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
        report = collect_diagnostics()
        assert report["status"] == "degraded"
        assert report["ready"] is False
        assert any("NVIDIA_API_KEY" in e for e in report["errors"])

    def test_openai_with_key_never_leaks_secret(self, monkeypatch):
        secret = "sk-super-secret-value-99999"
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "openai")
        monkeypatch.setenv("OPENAI_API_KEY", secret)
        monkeypatch.setenv("HANCOCK_API_KEY", "bearer-secret-12345")
        report = collect_diagnostics(model="gpt-4o-mini")
        assert report["ready"] is True
        assert report["backend"]["openai_api_key_configured"] is True
        assert report["security"]["api_auth_enabled"] is True
        serialized = json.dumps(report)
        assert secret not in serialized
        assert "bearer-secret-12345" not in serialized

    def test_invalid_backend_and_ollama_url(self, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "invalid_backend")
        report = collect_diagnostics()
        assert report["ready"] is False
        assert any("Unsupported HANCOCK_LLM_BACKEND" in e for e in report["errors"])

        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "ftp://bad-scheme")
        report2 = collect_diagnostics()
        assert report2["ready"] is False
        assert any("OLLAMA_BASE_URL" in e for e in report2["errors"])

    def test_inventory_discovers_repo_modules(self):
        inv = discover_hub_inventory()
        assert "pentest" in inv["modes"]
        assert "fuzz" in inv["modes"]
        assert len(inv["collectors"]) >= 1
        assert len(inv["formatters"]) >= 1
        assert inv["fuzzing"]["agent_present"] is True
        assert "libfuzzer" in inv["fuzzing"]["engines"]


class TestRenderDiagnostics:
    def test_render_markdown_and_text(self, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        report = collect_diagnostics(model="hancock")
        md = render_diagnostics_markdown(report)
        assert "# CyberViser ViserHub — Hancock Diagnostics Report" in md
        assert "## Dependencies" in md
        assert "## Hub Inventory" in md

        txt = render_diagnostics_text(report)
        assert "Hancock Diagnostics: READY" in txt
        assert "Inventory:" in txt


class TestReadinessAndSecurityHeaders:
    def test_security_headers_and_request_id_generated(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        assert r.headers.get("X-Request-ID")
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert r.headers.get("Referrer-Policy") == "no-referrer"
        assert "/v1/readiness" in r.get_json()["endpoints"]

    def test_request_id_propagated(self, client):
        r = client.get("/health", headers={"X-Request-ID": "req-abc-123"})
        assert r.headers.get("X-Request-ID") == "req-abc-123"

    def test_readiness_json_200(self, client, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        r = client.get("/v1/readiness")
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "ready"
        assert data["backend"]["model"] == "hancock-test"
        assert "inventory" in data

    def test_readiness_markdown_format(self, client, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        r = client.get("/v1/readiness?format=markdown")
        assert r.status_code == 200
        assert "text/markdown" in r.content_type
        assert "# CyberViser ViserHub — Hancock Diagnostics Report" in r.get_data(as_text=True)

    def test_readiness_degraded_returns_503(self, client, monkeypatch):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "nvidia")
        monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
        r = client.get("/v1/readiness")
        assert r.status_code == 503
        data = r.get_json()
        assert data["status"] == "degraded"
        assert data["ready"] is False


class TestDoctorCLI:
    def test_doctor_json_stdout(self, monkeypatch, capsys):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        with patch.object(sys, "argv", ["hancock_agent.py", "--doctor", "--json"]):
            with pytest.raises(SystemExit) as exc:
                hancock_agent.main()
        assert exc.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ready"] is True
        assert "inventory" in payload

    def test_doctor_markdown_to_file(self, monkeypatch, tmp_path):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "ollama")
        monkeypatch.setenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
        out_file = tmp_path / "diag.md"
        with patch.object(
            sys,
            "argv",
            ["hancock_agent.py", "--doctor", "--format", "markdown", "--output", str(out_file)],
        ):
            with pytest.raises(SystemExit) as exc:
                hancock_agent.main()
        assert exc.value.code == 0
        text = out_file.read_text(encoding="utf-8")
        assert "# CyberViser ViserHub — Hancock Diagnostics Report" in text

    def test_doctor_exits_1_when_degraded(self, monkeypatch, capsys):
        monkeypatch.setenv("HANCOCK_LLM_BACKEND", "openai")
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        with patch.object(sys, "argv", ["hancock_agent.py", "--doctor"]):
            with pytest.raises(SystemExit) as exc:
                hancock_agent.main()
        assert exc.value.code == 1
        out = capsys.readouterr().out
        assert "DEGRADED" in out
