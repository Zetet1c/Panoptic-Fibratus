#!/usr/bin/env python3
"""Interactive private Compose setup. Uses the repository's project and volumes."""

import hashlib
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)
FILES = "compose.yaml:compose.https.yaml"


def private(value, network=False):
    try:
        address = ipaddress.ip_network(value, strict=True)
        return (
            address.version == 4
            and (network or "/" not in value)
            and any(address.subnet_of(net) for net in NETWORKS)
            and re.fullmatch(r"[0-9.]+(/[1-9][0-9]?)?", value) is not None
        )
    except ValueError:
        return False


def ask(label, default="", network=False, optional=False):
    while True:
        answer = input(label + (" [" + default + "]" if default else "") + " > ").strip() or default
        if (not answer and optional) or private(answer, network):
            return answer
        print(
            "Enter a private IPv4 address" + (" or network in CIDR notation." if network else ".")
        )


def settings(existing):
    names = set(
        re.findall(
            r"(?m)^\s*(?:export\s+)?(COMPOSE_FILE|PANOPTIC_(?:BIND_IP|HOST|ORIGIN|ADMIN_NET|SENSOR_NET))\s*=",
            existing,
        )
    )
    if any(
        os.getenv(k)
        for k in (
            "COMPOSE_FILE",
            "PANOPTIC_BIND_IP",
            "PANOPTIC_HOST",
            "PANOPTIC_ORIGIN",
            "PANOPTIC_ADMIN_NET",
            "PANOPTIC_SENSOR_NET",
        )
    ):
        raise SystemExit(
            "Unset shell overrides for the Compose files and portal addresses before setup."
        )
    if names:
        if {
            "COMPOSE_FILE",
            "PANOPTIC_BIND_IP",
            "PANOPTIC_ADMIN_NET",
        } <= names and "PANOPTIC_ORIGIN" not in names:
            print("Using existing portal settings from .env.")
            return ""
        raise SystemExit(
            "Found existing proxy settings. Kept .env unchanged. See docs/PORTAL_ACCESS.md."
        )
    ssh = os.getenv("SSH_CONNECTION", "").split()
    bind = ssh[2] if len(ssh) == 4 and private(ssh[2]) else ""
    admin = ssh[0] if len(ssh) == 4 and private(ssh[0]) else ""
    if not bind:
        addresses = [
            ip
            for ip in subprocess.check_output(["hostname", "-I"], text=True).split()
            if private(ip)
        ]
        print("Local private addresses", ", ".join(addresses))
        if len(addresses) == 1:
            bind = addresses[0]
    bind = ask("VM address for private HTTPS", bind)
    admin = ask("Administrator workstation IP or trusted network", admin, True)
    sensor = ask("Sensor IP or subnet (Enter for admin sources only)", network=True, optional=True)
    return f"\nCOMPOSE_FILE={FILES}\nPANOPTIC_BIND_IP={bind}\nPANOPTIC_ADMIN_NET={admin}\n" + (
        f"PANOPTIC_SENSOR_NET={sensor}\n" if sensor else ""
    )


def compose(*args, capture=False, data=None):
    return subprocess.run(
        ["docker", "compose", *args],
        check=True,
        stdout=subprocess.PIPE if capture else None,
        input=data,
    ).stdout


def export_root():
    from server.portal import read_root, validate_root

    try:
        public = compose(
            "exec",
            "-T",
            "portal",
            "cat",
            "/data/caddy/pki/authorities/local/root.crt",
            capture=True,
        )
        validate_root(public)
    except (subprocess.CalledProcessError, OSError, ValueError):
        raise SystemExit("Check the portal's public root.crt and retry setup.") from None
    fingerprint = hashlib.sha256(public).hexdigest()
    path = ROOT / f"panoptic-{fingerprint[:12]}.crt"
    try:
        with path.open("xb") as file:
            file.write(public)
            os.fchmod(file.fileno(), 0o644)
    except FileExistsError:
        pass
    try:
        if read_root(path) != public:
            raise ValueError
    except (OSError, ValueError):
        raise SystemExit(f"Review the public certificate destination at {path}.") from None
    compose("exec", "-T", "panoptic", "python", "-m", "server.portal", data=public)
    return path, fingerprint


def main():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise SystemExit("Use a private interactive terminal for setup.")
    os.chdir(ROOT)
    os.umask(0o077)
    version = subprocess.check_output(
        ["docker", "version", "--format", "{{.Server.Version}}"], text=True
    )
    if int(version.split(".")[0]) < 28:
        raise SystemExit("Install Docker Engine 28 or newer first.")
    compose("version")
    env = ROOT / ".env"
    if env.is_symlink():
        raise SystemExit("Review the .env symlink before setup.")
    extra = settings(env.read_text() if env.exists() else "")
    print(extra)
    print(
        "This builds Panoptic, migrates its database and starts the private HTTPS portal on port 443."
    )
    if not extra:
        print("For an upgrade, keep a pre-upgrade snapshot and the current project volumes.")
    if input("Start the private portal with these settings? [y/N] ").lower() != "y":
        return
    if extra:
        with env.open("a") as file:
            file.write(extra)
    if b"portal" not in compose("config", "--services", capture=True).splitlines():
        raise SystemExit("Portal is missing from Compose. Review .env.")
    compose("up", "-d", "--build", "--wait", "--force-recreate", "panoptic", "portal")
    address = (
        compose("exec", "-T", "panoptic", "printenv", "PANOPTIC_ORIGIN", capture=True)
        .decode()
        .strip()
    )
    path, fingerprint = export_root()
    print("Transfer this public certificate to the administrator PC through a trusted channel.")
    print(path)
    print("File SHA-256", fingerprint)
    print(
        "Verify the file SHA-256 and trust it on the administrator PC once. See docs/PORTAL_ACCESS.md."
    )
    print("Open", address)
    token = (
        compose(
            "exec",
            "-T",
            "panoptic",
            "sh",
            "-c",
            "if test -f /data/setup-token; then cat /data/setup-token; fi",
            capture=True,
        )
        .decode()
        .strip()
    )
    if token:
        print("One-time administrator setup token (keep private)", token)
    else:
        print("Use your existing administrator account.")
    print("Open Sensor enrollment, select Guided setup, then choose Download Windows kit.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        raise SystemExit(
            "Compose setup failed. Check the output and docs/PORTAL_ACCESS.md."
        ) from exc
