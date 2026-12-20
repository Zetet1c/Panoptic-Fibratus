"""An authenticated, reusable Windows download with no enrollment credentials."""

import hashlib
import io
import json
import os
from functools import lru_cache
from http.client import HTTPException as HTTPError
from threading import Lock
from urllib.error import HTTPError as HTTPResponseError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener
from zipfile import ZipFile

from fastapi import APIRouter, HTTPException, Request, Response

from .auth import Admin
from .enrollment import INSTALLER, INSTALLER_HASH, require_https
from .portal import ROOT_FILE, read_root

router = APIRouter(tags=["Sensor enrollment"])
MAX_INSTALLER = 20 * 1024 * 1024
ASSET_HOSTS = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
download_lock = Lock()


def public_root(request):
    if os.getenv("PANOPTIC_PORTAL_ROOT") != "1":
        return b""
    try:
        return read_root(request.app.state.data / ROOT_FILE)
    except (OSError, ValueError):
        raise HTTPException(
            503,
            "Portal root missing or invalid. Run sudo python3 scripts/setup.py on the console VM.",
        ) from None


def metadata(request):
    error = ""
    try:
        root = public_root(request)
    except HTTPException as exc:
        root, error = b"", exc.detail
    return {
        "root_sha256": hashlib.sha256(root).hexdigest() if root else "",
        "kit_error": error,
        "installer_sha256": INSTALLER_HASH,
    }


class ManualRedirects(HTTPRedirectHandler):
    """Defer all redirects to the release-host check in download()."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download():
    # Follow only GitHub's HTTPS asset redirects. Never forward console headers
    # or surface signed asset URLs in logs and error responses.
    # Use the system HTTPS proxy when configured. The opener has no cookie jar.
    opener = build_opener(ManualRedirects)
    opener.addheaders = [("User-Agent", "Panoptic")]
    url = INSTALLER
    for hop in range(4):
        target = urlsplit(url)
        allowed = ASSET_HOSTS if hop else {"github.com"}
        if target.scheme != "https" or target.netloc not in allowed or target.fragment:
            raise ValueError("Unexpected release host")
        try:
            with opener.open(url, timeout=20) as reply:
                if reply.status != 200:
                    raise ValueError("Release unavailable")
                return reply.read(MAX_INSTALLER + 1)
        except HTTPResponseError as exc:
            with exc:
                if exc.code not in (301, 302, 303, 307, 308):
                    raise ValueError("Release unavailable") from None
                url = exc.headers.get("Location", "")
    raise ValueError("Too many release redirects")


@lru_cache(maxsize=1)
def installer():
    try:
        binary = download()
    except (OSError, HTTPError, ValueError):
        raise HTTPException(
            502,
            "Unable to download the Windows installer. Check access to GitHub Releases and retry.",
        ) from None
    if len(binary) > MAX_INSTALLER or hashlib.sha256(binary).hexdigest() != INSTALLER_HASH:
        raise HTTPException(
            502, "Windows installer verification failed. Check the console release."
        )
    return binary


@router.get("/enrollment-kit", response_class=Response)
def kit(request: Request, user: Admin):
    require_https(request)
    config = {"origin": request.app.state.origin, "root_pem": public_root(request).decode("ascii")}
    with download_lock:
        binary = installer()
    archive = io.BytesIO()
    with ZipFile(archive, "w") as bundle:
        bundle.writestr("Panoptic-Enroll.exe", binary)
        bundle.writestr("panoptic.json", json.dumps(config))
    return Response(
        archive.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="Panoptic-Enroll.zip"'},
    )
