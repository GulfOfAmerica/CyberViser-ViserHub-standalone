"""Tests for Round 4: field type checks, JSON 404/405, port validation, rate-limit fallback,
doctor --output directory error, and the SDK CLI --version flag.

No network access or gh authentication is required.
"""
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from unittest.mock import MagicMock

import hancock_agent

ROOT = Path(__file__).resolve().parent.parent
SDK_DIR = ROOT / "clients" / "python"

POST_ENDPOINTS = [
    "/v1/chat", "/v1/ask", "/v1/triage", "/v1/hunt", "/v1/respond", "/v1/code",
    "/v1/ciso", "/v1/sigma", "/v1/yara", "/v1/ioc",
    "/v1/fuzz/generate-harness", "/v1/fuzz/triage", "/v1/webhook",
]


def _mock_client():
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.choices[0].message.content = "ok"
    mock_resp.choices[0].delta.content = "ok"
    mock_client.chat.completions.create.return_value = mock_resp
    return mock_client


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("HANCOCK_API_KEY", raising=False)
    monkeypatch.delenv("HANCOCK_WEBHOOK_SECRET", raising=False)
    monkeypatch.setenv("HANCOCK_RATE_LIMIT", "100000")
    app = hancock_agent.build_app(_mock_client(), "hancock-test")
    app.testing = True
    return app.test_client()


class TestFieldTypeChecks:
    @pytest.mark.parametrize("endpoint", POST_ENDPOINTS)
    @pytest.mark.parametrize("field", ["message", "question", "alert", "target", "incident", "task"])
    @pytest.mark.parametrize("value", [5, 1.5, True, ["x"], {"a": 1}])
    def test_non_string_text_field_returns_400(self, client, endpoint, field, value):
        r = client.post(endpoint, json={field: value})
        assert r.status_code == 400, (endpoint, field, value, r.status_code)
        assert r.is_json
        assert r.get_json()["error"].startswith(f"{field} must be a string")

    @pytest.mark.parametrize("endpoint", POST_ENDPOINTS)
    @pytest.mark.parametrize("history", [
        ["plain string"],
        [{"role": "user"}],
        [{"role": 1, "content": "hi"}],
        [{"role": "user", "content": ["hi"]}],
        [{"role": "user", "content": "ok"}, "bad"],
    ])
    def test_malformed_history_entries_return_400(self, client, endpoint, history):
        r = client.post(endpoint, json={"message": "hi", "question": "hi", "history": history})
        assert r.status_code == 400, (endpoint, history, r.status_code)
        assert "history[" in r.get_json()["error"]

    def test_history_error_names_index(self, client):
        r = client.post("/v1/chat", json={
            "message": "hi",
            "history": [{"role": "user", "content": "ok"}, 7],
        })
        assert r.status_code == 400
        assert "history[1]" in r.get_json()["error"]

    @pytest.mark.parametrize("stream", ["true", 1, 0, [], {}])
    def test_non_boolean_stream_returns_400(self, client, stream):
        r = client.post("/v1/chat", json={"message": "hi", "stream": stream})
        assert r.status_code == 400
        assert r.get_json()["error"].startswith("stream must be a boolean")

    def test_null_fields_count_as_absent(self, client):
        r = client.post("/v1/chat", json={"message": "hi", "stream": None})
        assert r.status_code == 200
        r = client.post("/v1/ask", json={"question": "hi", "context": None})
        assert r.status_code == 200
        r = client.post("/v1/ask", json={"question": None})
        assert r.status_code == 400
        assert r.get_json()["error"] == "question required"

    def test_valid_history_and_stream_still_work(self, client):
        r = client.post("/v1/chat", json={
            "message": "hi",
            "history": [{"role": "user", "content": "earlier"}],
            "stream": False,
        })
        assert r.status_code == 200


class TestJsonErrorPages:
    def test_unknown_route_returns_json_404(self, client):
        r = client.get("/definitely/not/a/route")
        assert r.status_code == 404
        assert r.is_json
        body = r.get_json()
        assert body["error"] == "not found"
        assert body["path"] == "/definitely/not/a/route"

    def test_wrong_method_returns_json_405_with_allow(self, client):
        r = client.get("/v1/chat")
        assert r.status_code == 405
        assert r.is_json
        assert "not allowed" in r.get_json()["error"]
        assert "POST" in r.headers.get("Allow", "")

    def test_post_to_get_route_returns_json_405(self, client):
        r = client.post("/health", json={})
        assert r.status_code == 405
        assert r.is_json


def _main(argv, env=None):
    with patch.dict(os.environ, env or {}, clear=False):
        with patch.object(sys, "argv", ["hancock_agent.py", *argv]):
            with pytest.raises(SystemExit) as exc:
                hancock_agent.main()
    return exc.value.code


class TestPortValidation:
    @pytest.mark.parametrize("value,expected", [("1", 1), ("5000", 5000), ("65535", 65535), (" 8080 ", 8080)])
    def test_valid_ports(self, value, expected):
        assert hancock_agent.parse_port(value) == expected

    @pytest.mark.parametrize("value", ["0", "65536", "-1", "abc", "", "80.5"])
    def test_invalid_ports_raise(self, value):
        with pytest.raises(ValueError):
            hancock_agent.parse_port(value)

    @pytest.mark.parametrize("port", ["70000", "0", "abc", "-5"])
    def test_server_rejects_bad_port_flag(self, port, capsys):
        with patch.object(hancock_agent, "run_server") as run_server:
            code = _main(["--server", "--port", port])
        assert code == 2
        run_server.assert_not_called()
        assert "ERROR: invalid port" in capsys.readouterr().err

    def test_server_rejects_bad_env_port(self, capsys):
        with patch.object(hancock_agent, "run_server") as run_server:
            code = _main(["--server"], env={"HANCOCK_PORT": "nope"})
        assert code == 2
        run_server.assert_not_called()
        assert "ERROR: invalid port" in capsys.readouterr().err

    def test_invalid_env_port_does_not_break_version(self, capsys):
        code = _main(["--version"], env={"HANCOCK_PORT": "abc"})
        assert code == 0
        assert "Hancock" in capsys.readouterr().out

    def test_invalid_env_port_does_not_break_doctor(self):
        code = _main(["--doctor"], env={"HANCOCK_PORT": "abc"})
        assert code in (0, 1)


class TestRateLimitFallback:
    @pytest.mark.parametrize("raw,expected", [("abc", 60), ("0", 60), ("-3", 60), ("", 60), ("5", 5)])
    def test_env_positive_int(self, monkeypatch, raw, expected):
        monkeypatch.setenv("HANCOCK_RATE_LIMIT", raw)
        assert hancock_agent._env_positive_int("HANCOCK_RATE_LIMIT", 60) == expected

    def test_invalid_rate_limit_warns_and_app_starts(self, monkeypatch, capsys):
        monkeypatch.delenv("HANCOCK_API_KEY", raising=False)
        monkeypatch.setenv("HANCOCK_RATE_LIMIT", "lots")
        app = hancock_agent.build_app(_mock_client(), "hancock-test")
        assert app.test_client().get("/health").status_code == 200
        assert "HANCOCK_RATE_LIMIT" in capsys.readouterr().err


class TestDoctorOutputDirectory:
    def test_directory_output_gives_clear_error(self, tmp_path, capsys):
        with patch.object(sys, "argv", ["hancock_agent.py", "--doctor", "--output", str(tmp_path)]):
            with pytest.raises(SystemExit) as exc:
                hancock_agent.main()
        assert exc.value.code == 2
        assert "is a directory" in capsys.readouterr().err


class TestSdkCliVersion:
    def test_sdk_cli_version(self):
        proc = subprocess.run(
            [sys.executable, "hancock_cli.py", "--version"],
            cwd=SDK_DIR, capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == "hancock 0.7.0"
