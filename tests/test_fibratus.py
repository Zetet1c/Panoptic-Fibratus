"""Wire-contract checks against the v3.1.1 marshaller shape, with fictional values."""

import json
import os
import secrets
from pathlib import Path

import pytest
import yaml

from server.fibratus import config, normalize

# Refer to pkg/event/marshaller_windows.go#MarshalJSON and pkg/event/batch_test.go
# in the pinned upstream tree. Deliberately includes distinct event and process PIDs.
EVENT = {
    "seq": 45,
    "pid": 440,
    "tid": 33,
    "cpu": 2,
    "name": "CreateProcess",
    "category": "process",
    "description": "Creates a new process and its primary thread",
    "host": "WS-7.example.org",
    "timestamp": "2026-01-02T00:35:22.123456789+01:00",
    "params": {"username": "analyst"},
    "meta": {},
    "ps": {
        "pid": 2232,
        "ppid": 440,
        "name": "notepad.exe",
        "cmdline": "notepad.exe",
        "exe": r"C:\Windows\System32\notepad.exe",
        "cwd": "C:\\",
        "sid": "S-1-5-18",
        "args": [],
        "sessionid": 3,
        "parent": {"name": "explorer.exe"},
    },
}


def test_native_batch():
    meta = {
        "rule.name": "Editor started",
        "severity": "LOW",
        "tactic.name": "Execution",
        "technique.id": "T1059",
        "subtechnique.id": "T1059.001",
    }
    matched = {**EVENT, "meta": meta}
    record, alert = normalize([EVENT, matched])
    assert record == {
        "timestamp": "2026-01-01T23:35:22.123456Z",
        "hostname": EVENT["host"],
        "category": "process",
        "name": "CreateProcess",
        "severity": "unknown",
        "process": "notepad.exe",
        "parent": "explorer.exe",
        "command_line": "notepad.exe",
        "username": "analyst",
        "pid": 2232,
        "ppid": 440,
        "tactic": "",
        "technique": "",
        "action": "",
        "raw": EVENT,
    }
    assert alert == {
        **record,
        "name": "Editor started",
        "category": "alert",
        "severity": "low",
        "tactic": "Execution",
        "technique": "T1059.001",
        "raw": matched,
    }


def test_no_invented_severity_or_user():
    alert, raw = normalize(
        [
            {**EVENT, "meta": {"rule.name": "Example"}, "params": {}},
            {**EVENT, "meta": {"severity": "critical"}},
        ]
    )
    assert alert["category"] == "alert"
    assert alert["username"] == ""
    assert raw["category"] == "process"
    assert alert["severity"] == raw["severity"] == "unknown"


@pytest.mark.parametrize(
    "category, expected", [("net", "network"), ("mem", "memory"), ("file", "file")]
)
def test_missing_process_state(category, expected):
    event = {**EVENT, "category": category}
    del event["ps"]
    (record,) = normalize([event])
    assert record["category"] == expected
    assert record["pid"] == event["pid"]
    assert record["ppid"] is None
    assert not record["process"]


@pytest.mark.parametrize(
    "bad",
    [
        {"host": ""},
        {"timestamp": "2025-01-01"},
        {"timestamp": "2025-01-01T00:00:00"},
        {"timestamp": "2025-01-01T00:00:00+30:00"},
        {"ps": {"pid": True}},
        {"ps": {"pid": -1}},
        {"ps": {"pid": 2**32}},
        {"ps": {"parent": "invalid"}},
        {"name": None},
        {"category": "alert"},
        {"params": []},
        {"meta": {"rule.name": 12}},
        {"params": {"x": float("inf")}},
        {"extra": "\ud800"},
    ],
)
def test_reject_entire_bad_batch(bad):
    with pytest.raises(ValueError):
        normalize([EVENT, {**EVENT, **bad}])


@pytest.mark.parametrize(
    "payload", [[], EVENT, [EVENT] * 1001, [None], [{"id": "42", "title": "Event Log alert"}]]
)
def test_invalid_batch(payload):
    with pytest.raises(ValueError):
        normalize(payload)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org",
        "https://user@example.org",
        "https://example.org/",
        "https://[::1]:8443",
        "https://example.org:99999",
        "https://server",
        "https://example.org?foo",
        "https://example.org/#",
        "https://example.org/api",
        "https://server\n",
        "https://server\\path",
        "https://127.0.0.1:443",
        "https://server:0",
        "https://[::1]foo",
    ],
)
def test_https_only(url):
    if url in (
        "https://example.org/",
        "https://[::1]:8443",
        "https://server",
        "https://127.0.0.1:443",
    ):
        http = yaml.safe_load(config(url, secrets.token_urlsafe(), "raw"))["output"]["http"]
        assert http["endpoints"] == [url.rstrip("/") + "/api/v1/ingest"]
    else:
        with pytest.raises(ValueError):
            config(url, secrets.token_urlsafe(), "raw")


@pytest.mark.parametrize("mode", ["raw", "detections"])
def test_yaml_contract(mode):
    token = secrets.token_urlsafe()
    fragment = yaml.safe_load(config("https://example.org", token, mode))
    assert fragment["forward"] == (mode == "raw")
    if mode == "detections":
        assert fragment["filters"]["rules"] == {"enabled": True}
    assert not fragment["event"]["serialize-envs"]
    assert not fragment["output"]["console"]["enabled"]
    assert fragment["output"]["http"] == {
        "enabled": True,
        "endpoints": ["https://example.org/api/v1/ingest"],
        "method": "POST",
        "serializer": "json",
        "timeout": "3s",
        "enable-gzip": True,
        "username": "panoptic",
        "password": token,
    }

    # Reproduce the upstream check offline using the documented source pin.
    if checkout := os.environ.get("FIBRATUS_SOURCE"):
        from jsonschema import Draft7Validator

        root = Path(checkout)
        validator = Draft7Validator(
            json.loads((root / "pkg/config/config.schema.json").read_text())
        )
        validator.validate(fragment)
        merged = yaml.safe_load((root / "configs/fibratus.yml").read_text())
        _merge(merged, fragment)
        validator.validate(merged)
        assert [name for name, cfg in merged["output"].items() if cfg["enabled"]] == ["http"]


def _merge(target, fragment):
    for key, value in fragment.items():
        if isinstance(value, dict):
            _merge(target.setdefault(key, {}), value)
        else:
            target[key] = value


def test_no_unsupported_configuration():
    with pytest.raises(ValueError):
        config("https://example.org", secrets.token_urlsafe(), "both")
    with pytest.raises(ValueError):
        config("https://example.org", secrets.token_urlsafe(), "raw", "unsupported.pem")
