"""FastAPI application: API, security middleware and the single-page UI."""

from __future__ import annotations

import hmac
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import DataError

from . import __version__, audit, brief
from .api import router
from .config import ROOT, get_settings
from .db import init_db
from .gate import Gate
from .saying import Saying

FRONTEND = ROOT / "frontend"
# Fresh per launch; injected into the page and required on every mutating
# API call, so another website open in the same browser can't drive Elucetic.
CSRF_TOKEN = secrets.token_urlsafe(32)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="Elucetic", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


_BASE = ("default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; "
         "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
PAGE = _BASE + "; script-src 'self'; connect-src 'self' http://127.0.0.1:8760"
NOTHING = _BASE  # reports and downloads: no scripts at all


def _allowed_hosts() -> set[str]:
    port = get_settings().port
    return {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", "127.0.0.1", "localhost"}


@app.middleware("http")
async def local_only_guard(request: Request, call_next):
    host = (request.headers.get("host") or "").lower()
    if host not in _allowed_hosts():
        return JSONResponse({"detail": "Elucetic only accepts requests addressed to localhost."}, status_code=403)
    # Browsers say where a request comes from. Another website (or another
    # local app) must not reach the API, not even with a plain link or image:
    # some reads, such as building a report, are recorded in the chain of custody.
    site = request.headers.get("sec-fetch-site", "")
    if request.url.path.startswith("/api/") and site not in ("", "same-origin", "none"):
        return JSONResponse({"detail": "Requests from other websites are not accepted."}, status_code=403)
    if request.url.path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
        supplied = request.headers.get("x-elucetic-token", "")
        if not hmac.compare_digest(supplied, CSRF_TOKEN):
            return JSONResponse({"detail": "Missing or invalid local security token. Reload the page."}, status_code=403)
    person = getattr(request.state, "person", None)
    audit.account.set(f"{person['name'][:60]} ({person['id']})" if person else "")
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    # What a page may do, should text from evidence ever get into one as code: nothing.
    response.headers.setdefault("Content-Security-Policy", PAGE if request.url.path == "/" else NOTHING)
    return response


app.add_middleware(Gate, port=get_settings().port)  # outside everything else


@app.exception_handler(DataError)
async def unusable_value(_: Request, __: DataError):
    """A number too large, or text the database can't hold: the request is at
    fault, not Elucetic."""
    return JSONResponse({"detail": "That request contains a value Elucetic can't use."}, status_code=422)


@app.exception_handler(RequestValidationError)
async def invalid_request(_: Request, exc: RequestValidationError):
    # Without echoing the input back: it may hold secrets, or text that can't be encoded.
    return JSONResponse({"detail": [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]},
                        status_code=422)


def _what_is_going_on() -> str:
    from sqlalchemy import func, select

    from .db import session_scope
    from .models import Case, Job

    with session_scope() as s:
        jobs = s.scalar(select(func.count()).select_from(Job).where(Job.status.in_(("queued", "running")))) or 0
        n = s.scalar(select(func.count()).select_from(Case).where(Case.status == "open")) or 0
    if jobs:
        return "Analysing evidence"
    return f"{n} open {'case' if n == 1 else 'cases'}" if n else "No open cases"


saying = Saying(_what_is_going_on)


class Frontend(StaticFiles):
    """The page's own files. Their addresses carry Elucetic's version, so the
    browser may keep them; anything without one it checks again each time."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if response.status_code in (200, 304):
            versioned = f"v={__version__}".encode() in scope.get("query_string", b"").split(b"&")
            keep = "max-age=31536000, immutable" if versioned else "max-age=604800" if path.endswith(".woff2") else "no-cache"
            response.headers["Cache-Control"] = keep
        return response


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"ok": True, "version": __version__, "line": saying.line()}


@app.get("/brief", include_in_schema=False)
def brief_for_home(request: Request, q: str = ""):
    """What Elucetic Home shows about this app, and what the search box finds in it.
    Home asks from the control centre; a browser says where a request comes from, so
    one that does is a page and is refused."""
    if request.headers.get("sec-fetch-site") or request.headers.get("origin"):
        return JSONResponse({"detail": "Only Elucetic Home may ask for this."}, status_code=403)
    q = q.strip().lower()[:100]
    return {"items": brief.find(q)} if q else brief.brief()


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    from fastapi.responses import FileResponse

    return FileResponse(FRONTEND / "elucetic.svg", media_type="image/svg+xml")


app.include_router(router)
app.mount("/static", Frontend(directory=str(FRONTEND)), name="static")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def index():
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    html = html.replace("__ELUCETIC_TOKEN__", CSRF_TOKEN).replace("__ELUCETIC_VERSION__", __version__)
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})
