"""Single-process Panoptic application and same-origin web console."""

import asyncio
import logging
import re
import sqlite3
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from markdown_it import MarkdownIt

from . import (
    auth,
    dashboard,
    deployments,
    endpoint_history,
    endpoint_rules,
    enrollment,
    ingestion,
    inventory,
    investigations,
    kit,
    live,
    pairing,
    records,
    rules,
)
from .auth import SignedIn
from .core import ROOT, VERSION, initialize, prune


async def maintain(state):
    while True:
        await asyncio.sleep(3600)
        try:
            await asyncio.to_thread(prune, state)
        except sqlite3.Error:
            logging.exception("Retention cycle failed")


@asynccontextmanager
async def lifespan(app):
    initialize(app.state)
    task = asyncio.create_task(maintain(app.state))
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="Panoptic",
    version=VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
    description="Use your console session or a scoped Bearer key for polling. Ingest accepts per-endpoint HTTP Basic credentials over TLS.",
)
for module in (
    auth,
    inventory,
    ingestion,
    records,
    dashboard,
    rules,
    deployments,
    enrollment,
    kit,
    pairing,
    endpoint_history,
    endpoint_rules,
    live,
    investigations,
):
    app.include_router(module.router, prefix="/api/v1")


def error(status, message):
    return JSONResponse({"detail": message}, status_code=status)


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    # Avoid reflecting passwords and other submitted values into errors.
    first = exc.errors()[0]
    return error(422, "Invalid " + ".".join(map(str, first["loc"]))[:120])


@app.exception_handler(sqlite3.IntegrityError)
async def conflict(request, exc):
    return error(409, "Duplicate name or unavailable related record")


@app.exception_handler(sqlite3.OperationalError)
async def unavailable(request, exc):
    logging.error("Database error: %s", exc.sqlite_errorname)
    return error(503, "Storage unavailable. Retry later.")


@app.exception_handler(OverflowError)
async def out_of_range(request, exc):
    return error(422, "Value out of range")


@app.middleware("http")
async def protect(request: Request, call_next):
    async def handle():
        if request.method not in ("GET", "HEAD"):
            origin = request.app.state.origin or str(request.base_url).rstrip("/")
            if (
                request.headers.get("origin", origin) != origin
                or request.headers.get("sec-fetch-site") == "cross-site"
            ):
                return error(403, "Cross-origin request blocked")
            if (
                request.headers.get("content-type", "").split(";")[0].lower().strip()
                != "application/json"
            ):
                return error(415, "Use application/json")
            limit = 4 * 1024 * 1024 if request.url.path == "/api/v1/ingest" else 256 * 1024
            length = request.headers.get("content-length", "")
            if not length.isdecimal() or len(length) > 10 or "transfer-encoding" in request.headers:
                return error(411, "Content-Length required")
            if int(length) > limit:
                return error(413, "Request too large")
        return await call_next(request)

    response = await handle()
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
    )
    if request.app.state.origin:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


@app.get("/guide/{name}.md", include_in_schema=False)
def guide(name: str, user: SignedIn):
    if not re.fullmatch("[A-Z_]+", name):
        raise HTTPException(404)
    path = ROOT / "docs" / (name + ".md")
    if not path.is_file():
        raise HTTPException(404)
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    tokens = md.parse(path.read_text())
    for i, token in enumerate(tokens):
        if token.type == "heading_open":
            slug = re.sub("[^a-z0-9 -]", "", tokens[i + 1].content.lower()).replace(" ", "-")
            token.attrSet("id", slug)
    body = md.renderer.render(tokens, md.options, {})
    body = body.replace(
        'href="../',
        'href="https://github.com/arhodges20/Panoptic-Fibratus/blob/main/',
    )
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{name} · Panoptic</title>
    <style>body{{background:#101117;color:#d7d9e3;font:16px/1.65 system-ui;max-width:960px;margin:4vh auto;padding:0 5%;overflow-wrap:anywhere}}
    a{{color:#b8a1ff}} code{{color:#ccc3fc}} pre,th,td{{background:#1a1b24;padding:12px}}
    pre,table{{display:block;overflow:auto}} td{{min-width:150px;vertical-align:top}}</style>
    <a href="/#docs">← Panoptic guides</a>{body}""")


@app.get("/api/docs", include_in_schema=False)
def docs(user: SignedIn):
    return HTMLResponse("""<!doctype html><title>Panoptic API</title><link rel=icon href="/panoptic.svg">
    <link rel="stylesheet" href="/api/assets/swagger-ui.css"><div id="api"></div>
    <script src="/api/assets/swagger-ui-bundle.js"></script><script src="/api/init.js"></script>""")


@app.get("/api/init.js", include_in_schema=False)
def init_docs():
    from fastapi import Response

    return Response(
        "SwaggerUIBundle({url:'/api/openapi.json',dom_id:'#api',validatorUrl:null});",
        media_type="application/javascript",
    )


if (ROOT / "web/dist/index.html").is_file():
    app.mount("/", StaticFiles(directory=ROOT / "web/dist", html=True))
