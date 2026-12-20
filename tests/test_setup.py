import pytest

from scripts.setup import private, settings


@pytest.mark.parametrize(
    "value",
    ["0.0.0.0", "192.168.1.30/24", "10.0.0.0/7", "8.8.8.8", "127.0.0.1", "192.168.1.1\nX=1", "::1"],
)
def test_reject_networks(value):
    assert not private(value, True)


def test_private_setup(monkeypatch):
    for key in [
        "COMPOSE_FILE",
        "PANOPTIC_ADMIN_NET",
        "PANOPTIC_HOST",
        "PANOPTIC_BIND_IP",
        "PANOPTIC_ORIGIN",
        "PANOPTIC_SENSOR_NET",
    ]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SSH_CONNECTION", "192.168.2.12 3000 192.168.2.10 22")
    inputs = iter(["", "", "10.12.35.0/24"])
    monkeypatch.setattr("builtins.input", lambda _: next(inputs))
    result = settings("PANOPTIC_RETENTION_DAYS=75")
    assert "PANOPTIC_BIND_IP=192.168.2.10" in result and "PANOPTIC_ADMIN_NET=192.168.2.12" in result
    assert "PANOPTIC_SENSOR_NET=10.12.35.0/24" in result
    assert settings(result) == ""
    with pytest.raises(SystemExit):
        settings("PANOPTIC_ORIGIN=https://other.example")
