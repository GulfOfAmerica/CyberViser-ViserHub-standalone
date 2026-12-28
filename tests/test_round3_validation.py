"""Tests for Round 3: JSON body validation, --version, doctor --output overwrite guard, readiness format."""
import json
import sys
from unittest.mock import MagicMock, patch

import pytest

import hancock_agent

POST_ENDPOINTS = [
    "/v1/chat", "/v1/ask", "/v1/triage", "/v1/hunt", "/v1/respond", "/v1/code",
    "/v1/ciso", "/v1/sigma", "/v1/yara", "/v1/ioc",
    "/v1/fuzz/generate-harness", "/v1/fuzz/triage", "/v1/webhook",
]


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("HANCOCK_API_KEY", raising=False)
    monkeypatch.delenv("HANCOCK_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("HANCOCK_RATE_LIMIT", "10000")
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices[0].message.content = "ok"
    mock_resp.choices[0].delta.content = "ok"
    mock_client.chat.completions.create.return_value = mock_resp
    app = hancock_agent.build_app(mock_client, "hancock-test")
    app.testing = True
    return app.test_client()


class TestJsonBodyValidation:
    @pytest.mark.parametrize("endpoint", POST_ENDPOINTS)
    @pytest.mark.parametrize("body", ["[1, 2]", '"text"', "42", "true", "null"])
    def test_non_object_json_returns_400(self, client, endpoint, body):
        r = client.post(endpoint, data=body, content_type="application/json")
        assert r.status_code == 400, (endpoint, body, r.status_code)
        assert r.is_json
        assert "JSON object" in r.get_json()["error"]

    @pytest.mark.parametrize("endpoint", POST_ENDPOINTS)
    def test_malformed_json_returns_400_json(self, client, endpoint):
        r = client.post(endpoint, data="{bad", content_type="application/json")
        assert r.status_code == 400
        assert r.get_json()["error"] == "invalid JSON body"

    @pytest.mark.parametrize("endpoint", POST_ENDPOINTS)
    def test_empty_body_returns_400_json(self, client, endpoint):
        r = client.post(endpoint, data="", content_type="application/json")
        assert r.status_code == 400
        assert "request body required" in r.get_json()["error"]

    def test_error_names_received_type(self, client):
        r = client.post("/v1/chat", data="[1]", content_type="application/json")
        assert "got list" in r.get_json()["error"]
        r = client.post("/v1/chat", data="null", content_type="application/json")
        assert "got null" in r.get_json()["error"]

    def test_valid_object_still_works(self, client):
        r = client.post("/v1/ask", json={"question": "hello"})
        assert r.status_code == 200
        assert r.get_json()["answer"] == "ok"

    def test_missing_field_error_unchanged(self, client):
        r = client.post("/v1/ask", json={})
        assert r.status_code == 400
        assert r.get_json()["error"] == "question required"

    def test_body_without_json_content_type_still_parsed(self, client):
        r = client.post("/v1/ask", data=json.dumps({"question": "hi"}), content_type="text/plain")
        assert r.status_code == 200


class TestVersion:
    def test_version_matches_release(self):
        assert hancock_agent.VERSION == "0.6.0"

    def test_sdk_version_matches_release(self):
        from pathlib import Path
        root = Path(hancock_agent.__file__).parent
        assert '__version__ = "0.6.0"' in (root / "clients" / "python" / "__init__.py").read_text()
        assert 'version = "0.6.0"' in (root / "pyproject.toml").read_text()

    def test_cli_version_flag(self, capsys):
        with patch.object(sys, "argv", ["hancock_agent.py", "--version"]):
            with pytest.raises(SystemExit) as exc:
                hancock_agent.main()
        assert exc.value.code == 0
        assert "0.6.0" in capsys.readouterr().out

    def test_health_reports_version(self, client):
        assert client.get("/health").get_json()["version"] == "0.6.0"


class TestReadinessFormat:
    def test_unknown_format_returns_400(self, client):
        r = client.get("/v1/readiness?format=xml")
        assert r.status_code == 400
        assert "invalid format" in r.get_json()["error"]

    @pytest.mark.parametrize("fmt", ["json", "md", "markdown", "JSON"])
    def test_known_formats_ok(self, client, fmt):
        r = client.get(f"/v1/readiness?format={fmt}")
        assert r.status_code in (200, 503)


def _run_doctor(argv):
    with patch.object(sys, "argv", ["hancock_agent.py", *argv]):
        with pytest.raises(SystemExit) as exc:
            hancock_agent.main()
    return exc.value.code


class TestDoctorOutputGuard:
    def test_refuses_to_overwrite_existing_file(self, tmp_path, capsys):
        out = tmp_path / "diag.json"
        out.write_text("keep me", encoding="utf-8")
        code = _run_doctor(["--doctor", "--json", "--output", str(out)])
        assert code == 2
        assert out.read_text(encoding="utf-8") == "keep me"
        assert "--force" in capsys.readouterr().err

    def test_force_overwrites(self, tmp_path):
        out = tmp_path / "diag.json"
        out.write_text("old", encoding="utf-8")
        code = _run_doctor(["--doctor", "--json", "--output", str(out), "--force"])
        assert code in (0, 1)
        assert json.loads(out.read_text(encoding="utf-8"))["ready"] in (True, False)

    def test_new_file_written_without_force(self, tmp_path):
        out = tmp_path / "new.json"
        code = _run_doctor(["--doctor", "--json", "--output", str(out)])
        assert code in (0, 1)
        assert out.exists()

    def test_unwritable_path_gives_clear_error(self, tmp_path, capsys):
        out = tmp_path / "missing-dir" / "diag.json"
        code = _run_doctor(["--doctor", "--json", "--output", str(out)])
        assert code == 2
        assert "cannot write" in capsys.readouterr().err
