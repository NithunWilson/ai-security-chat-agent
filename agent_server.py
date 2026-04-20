from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from starlette.datastructures import Headers
from starlette.types import Scope, Receive, Send
import urllib.parse
import json

from ml_engine.inference_engine import InferenceEngine
from alerts.session_manager import session_manager
from security_agent.proxy import forward_request, shutdown_client
from dashboard.api import router as dashboard_router
from dashboard.chat_api import router as chat_router

# Initialise the inference engine once at startup
engine = InferenceEngine()


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await shutdown_client()


app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(dashboard_router, prefix="")
app.include_router(chat_router, prefix="/api")

app.mount("/static", StaticFiles(directory="dashboard/static"), name="static")


@app.get("/dashboard", response_class=HTMLResponse)
async def get_dashboard():
    with open("dashboard/templates/index.html") as f:
        return f.read()


@app.middleware("http")
async def monitor(request: Request, call_next):
    # Skip security scanning for internal dashboard / API / static routes
    excluded_paths = ("/dashboard", "/api/", "/ws/", "/static", "/favicon.ico")
    for path in excluded_paths:
        if request.url.path.startswith(path):
            return await call_next(request)

    # Read body ONCE here — we'll pass it to both the scanner and the proxy
    body: bytes = await request.body()

    # ── Build request_data for the ML engine ──────────────────────────────
    params = dict(request.query_params)

    if request.method == "POST" and body:
        body_str = body.decode("utf-8", errors="ignore")
        content_type = request.headers.get("content-type", "")

        if "application/json" in content_type:
            try:
                parsed = json.loads(body_str)
                if isinstance(parsed, dict):
                    params.update(parsed)
            except Exception:
                pass
        else:
            # Default: treat as form-encoded
            try:
                parsed = urllib.parse.parse_qs(body_str)
                for k, v in parsed.items():
                    params[k] = v[0]
            except Exception:
                pass

    request_data = {
        "ip": request.client.host if request.client else "unknown",
        "url": str(request.url),
        "method": request.method,
        "params": params,
        "headers": dict(request.headers),
        "body": body.decode("utf-8", errors="ignore"),
    }

    # ── Run ML detectors ──────────────────────────────────────────────────
    alerts = engine.scan(request_data)

    if alerts:
        session = session_manager.create_session(alerts, request_data)
        print("\n⚠  SECURITY ALERT DETECTED")
        print(f"Session ID: {session['id']}")
        for alert in alerts:
            print(f"  {alert['vulnerability']} ({alert['confidence']:.2f})")

    # ── Forward original request to DVWA ─────────────────────────────────
    return await forward_request(request, body)


# Catch-all proxy route
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy(path: str, request: Request):
    body = await request.body()
    return await forward_request(request, body)
