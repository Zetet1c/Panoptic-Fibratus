import json

import pytest

from examples import poll


@pytest.fixture
def delivery(monkeypatch):
    monkeypatch.setenv("PANOPTIC_URL", "https://panoptic.example.org")
    monkeypatch.setenv("PANOPTIC_KEY", "fixture")
    monkeypatch.setenv("SINK_URL", "https://collector.example.org")
    monkeypatch.setenv("SINK_TOKEN", "fixture")
    row = {
        "id": 6,
        "timestamp": "2026-01-01T00:00:00.000000Z",
        "received": "2026-01-01T00:00:03.000000Z",
        "username": "demo",
        "name": "Test",
        "hostname": "example",
        "endpoint_id": 7,
        "process": "notepad.exe",
        "parent": "explorer.exe",
        "pid": 9,
        "ppid": 8,
        "severity": "low",
        "tactic": "Execution",
        "technique": "T1059.001",
        "status": "New",
        "raw": {"synthetic": True},
        "command_line": "private",
    }
    requests = []
    reply = {}

    def fake_request(url, auth, body=None, mime=None):
        requests.append((url, auth, body))
        if not body:
            return (
                {"items": [], "next_cursor": 6}
                if "cursor=6" in url
                else {"items": [row], "next_cursor": 6}
            )
        return reply

    monkeypatch.setattr(poll, "request", fake_request)
    return requests, reply


def test_elastic_retries_with_stable_ids(delivery, tmp_path):
    requests, reply = delivery
    state = tmp_path / "state"
    reply.update(items=[{"create": {"status": 429}}])
    with pytest.raises(RuntimeError):
        poll.poll("alerts", "elastic", state, 1)
    assert not state.exists()
    reply.update(items=[{"create": {"status": 409}}])
    poll.poll("alerts", "elastic", state, 1)
    assert requests[1] == requests[3]
    url, auth, body = requests[1]
    assert url.endswith("/logs-panoptic.alerts-default/_bulk")
    assert auth.startswith("ApiKey ")
    action, doc = map(json.loads, body.splitlines())
    assert action["create"]["_id"] == doc["event"]["id"]
    assert "raw" not in doc and b"private" not in body
    assert doc["threat"]["technique"] == {"id": "T1059", "subtechnique": {"id": "T1059.001"}}
    poll.poll("alerts", "elastic", state, 1)
    assert len(requests) == 5
    assert "cursor=6" in requests[-1][0]


def test_splunk_requires_success_code(delivery, tmp_path):
    requests, reply = delivery
    state = tmp_path / "state"
    reply.update(code=5)
    with pytest.raises(RuntimeError):
        poll.poll("alerts", "splunk", state, 1)
    assert not state.exists()
    reply.update(code=0)
    poll.poll("alerts", "splunk", state, 1)
    url, auth, body = requests[1]
    assert url.endswith("/services/collector/event")
    assert auth.startswith("Splunk ")
    assert json.loads(body)["sourcetype"] == "panoptic:alerts"
    assert json.loads(state.read_text())["cursor"] == 6
    with pytest.raises(ValueError):
        poll.poll("events", "splunk", state, 1)


@pytest.mark.parametrize(
    "url",
    [
        "http://collector.example.org",
        "https://user@collector.example.org",
        "https://collector.example.org/path",
    ],
)
def test_https_origins_only(monkeypatch, url):
    monkeypatch.setenv("PANOPTIC_URL", url)
    with pytest.raises(ValueError):
        poll.origin("PANOPTIC_URL")
