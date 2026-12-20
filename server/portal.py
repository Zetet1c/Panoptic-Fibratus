"""Public portal CA handling, shared by the host wizard and the application."""

import os
import ssl
import stat
import sys
import tempfile
import time
from pathlib import Path

ROOT_FILE = "portal-root.crt"
MAX_PEM = 12 * 1024  # Leave space for escaped newlines and the origin in a 16 KiB profile.


def validate_root(public: bytes) -> None:
    """Accept only one canonical PEM CA certificate, exactly as Caddy exports it."""
    if not public or len(public) > MAX_PEM:
        raise ValueError("Invalid public root size")
    der = ssl.PEM_cert_to_DER_cert(public.decode("ascii"))
    if public != ssl.DER_cert_to_PEM_cert(der).encode("ascii"):
        raise ValueError("Expected a single PEM certificate")
    # Match the exact CA bytes, even if the runtime preloads other trust anchors.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=der)
    index = context.get_ca_certs(binary_form=True).index(der)
    cert = context.get_ca_certs()[index]
    subject = dict(item for rdns in cert["subject"] for item in rdns)
    if cert["subject"] != cert["issuer"] or not subject.get("commonName", "").startswith(
        "Caddy Local Authority - "
    ):
        raise ValueError("Expected a Caddy root certificate")
    if (
        not ssl.cert_time_to_seconds(cert["notBefore"])
        <= time.time()
        <= ssl.cert_time_to_seconds(cert["notAfter"])
    ):
        raise ValueError("Check the root certificate validity period")


def read_root(path: Path) -> bytes:
    def open_regular(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=open_regular) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Expected a regular certificate file")
        public = source.read(MAX_PEM + 1)
    validate_root(public)
    return public


def mirror_root(directory: Path, public: bytes) -> None:
    validate_root(public)
    # Atomic publication also replaces stale links without following them.
    with tempfile.TemporaryDirectory(dir=directory) as staging:
        path = Path(staging) / ROOT_FILE
        with path.open("xb") as target:
            target.write(public)
        path.replace(directory / ROOT_FILE)


if __name__ == "__main__":
    if os.getenv("PANOPTIC_PORTAL_ROOT") != "1":
        raise SystemExit("Enable the private HTTPS Compose profile before copying the portal root.")
    try:
        mirror_root(Path("/data"), sys.stdin.buffer.read(MAX_PEM + 1))
    except (OSError, ValueError):
        raise SystemExit("Check Caddy's public root certificate and /data permissions.") from None
