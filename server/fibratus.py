"""Fibratus v3.1.1 native output.http contract, independent of transport and storage."""

import math
import re
from datetime import UTC, datetime
from ipaddress import ip_address
from urllib.parse import urlsplit

import yaml

_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)",
    re.ASCII,
)
_CATEGORIES = {
    "registry",
    "file",
    "net",
    "process",
    "thread",
    "module",
    "handle",
    "driver",
    "mem",
    "object",
    "threadpool",
    "other",
    "unknown",
    "network",
    "memory",
}
_SEVERITIES = {"low", "medium", "high", "critical", "informational"}


def _ingest_url(origin: str) -> str:
    if not origin.isascii() or re.search(r"[\s\x00-\x1f\x7f\\@?#%]", origin):
        raise ValueError("Use a plain HTTPS origin without paths, credentials or query parameters")
    url = urlsplit(origin)
    host = url.hostname
    if (
        url.scheme != "https"
        or not host
        or url.path not in ("", "/")
        or url.port == 0
        or url.netloc.endswith(":")
    ):
        raise ValueError("Enter a valid HTTPS origin such as https://panoptic.example.org")
    try:
        ip = ip_address(host)
    except ValueError:
        if any(
            not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ) or all(label.isdigit() for label in host.split(".")):
            raise ValueError("Invalid server hostname") from None
    else:
        host = f"[{ip}]" if ip.version == 6 else str(ip)
    authority = f"{host}:{url.port}" if url.port else host
    if authority != url.netloc.lower():
        raise ValueError("Invalid server authority")
    target = f"https://{authority}/api/v1/ingest"
    if len(target) > 255:
        raise ValueError("Fibratus limits the endpoint URL to 255 characters")
    return target


def config(origin: str, token: str, mode: str, ca: str = "") -> str:
    """Generate a YAML merge fragment. Do not silently replace rules or alert senders."""
    if mode not in ("detections", "raw"):
        raise ValueError("Choose detections or raw")
    if ca:
        raise ValueError("Use a certificate trusted by Windows on the endpoint")
    if not re.fullmatch(r"[a-zA-Z0-9_.~-]{1,256}", token):
        raise ValueError("Invalid sensor token")
    # Fibratus prints headers at startup and in /config. Its password field is masked.
    output = {
        "console": {"enabled": False},
        "http": {
            "enabled": True,
            "endpoints": [_ingest_url(origin)],
            "method": "POST",
            "serializer": "json",
            "enable-gzip": True,
            "timeout": "3s",
            "username": "panoptic",
            "password": token,
        },
    }
    settings = {
        "forward": mode == "raw",
        "event": {"serialize-envs": False},
        "output": output,
    }
    if mode == "detections":
        settings["filters"] = {"rules": {"enabled": True}}
    warning = (
        "# RAW LAB ONLY. Forwarding mode disables the local rule engine.\n"
        if mode == "raw"
        else "# Detection mode. Preserve local rule paths and alert senders.\n"
    )
    return (
        "# Fibratus v3.1.1. Sensitive fragment. Back up fibratus.yml, then merge by key.\n"
        "# Disable other output sinks. Use a server certificate trusted by Windows.\n"
        + warning
        + yaml.safe_dump(settings, sort_keys=False, width=300)
    )


def _validate_json(value: object, depth: int = 0) -> None:
    # JSON decoders can accept lone surrogate escapes and non-finite numbers.
    # Reject these even in unindexed fields so evidence can be re-serialized safely.
    if depth > 32:
        raise ValueError("Event nesting exceeds limit")
    if isinstance(value, dict):
        for key, child in value.items():
            key.encode("utf-8")
            _validate_json(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _validate_json(child, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("Invalid numeric value")


def _mapping(obj: dict, key: str) -> dict:
    value = obj.get(key, {})
    if not isinstance(value, dict):
        raise TypeError(f"Invalid {key} object")
    return value


def _text(obj: dict, key: str, maximum: int = 512, required: bool = False) -> str:
    value = obj.get(key, "")
    if not isinstance(value, str) or len(value) > maximum or "\0" in value:
        raise ValueError(f"Invalid {key}")
    if required and not value.strip():
        raise ValueError(f"Missing {key}")
    return value


def _pid(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not 0 <= value < 2**32:
        raise ValueError("Invalid process identifier")
    return value


def _timestamp(value: str) -> str:
    if not _TIMESTAMP.fullmatch(value):
        raise ValueError("Expected RFC 3339 timestamp with offset")
    try:
        stamp = datetime.fromisoformat(value).astimezone(UTC)
    except (OverflowError, ValueError):
        raise ValueError("Invalid timestamp") from None
    # The original (up to nanosecond precision) is retained in raw.
    return stamp.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _event(event: object) -> dict:
    if not isinstance(event, dict):
        raise TypeError("Expected a Fibratus event object")
    meta = _mapping(event, "meta")
    params = _mapping(event, "params")
    ps = _mapping(event, "ps")
    parent = _mapping(ps, "parent")
    category = _text(event, "category", 32, required=True).lower()
    if category not in _CATEGORIES:
        raise ValueError("Unknown Fibratus event category")
    name = _text(event, "name", required=True)
    rule = _text(meta, "rule.name").strip()
    # A native HTTP event is not the alert sender's Alert object. Only a rule
    # marker establishes a detection, and severity requires an explicit label.
    severity = _text(meta, "severity").lower() if rule else ""
    process_params = params if category == "process" and not ps else {}
    return {
        "timestamp": _timestamp(_text(event, "timestamp", 40, required=True)),
        "hostname": _text(event, "host", 255, required=True),
        "name": rule or name,
        "category": "alert"
        if rule
        else {"net": "network", "mem": "memory"}.get(category, category),
        "severity": severity if severity in _SEVERITIES else "unknown",
        "process": _text(ps or process_params, "name"),
        "parent": _text(parent, "name"),
        "command_line": _text(ps or process_params, "cmdline", 32768),
        "username": _text(params, "username") or _text(ps, "username"),
        "tactic": _text(meta, "tactic.name") or _text(meta, "tactic.id"),
        "technique": _text(meta, "subtechnique.id") or _text(meta, "technique.id"),
        "action": "",
        "pid": _pid(ps.get("pid", process_params.get("pid", event.get("pid")))),
        "ppid": _pid((ps or process_params).get("ppid")),
        "raw": event,
    }


def normalize(payload: object) -> list[dict]:
    """Normalize a complete native batch, or reject it without partial results."""
    if not isinstance(payload, list) or not 1 <= len(payload) <= 1000:
        raise ValueError("Expected a JSON array of 1 to 1000 events")
    _validate_json(payload)
    try:
        return [_event(event) for event in payload]
    except TypeError as error:
        raise ValueError(str(error)) from error
