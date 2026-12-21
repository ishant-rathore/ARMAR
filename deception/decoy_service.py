"""ARMAR isolated decoy service (honeypot).

Three traps:
  - decoy-admin-portal : fake admin login and dashboard  (/portal)
  - decoy-db           : fake customer database API      (/db/api/customers)
  - decoy-ssh          : banner-only SSH listener on a TCP port (default 2222)

Safety:
  - Synthetic credentials and synthetic data only. No real credentials, no real data.
  - Sends every captured event to the ARMAR API and heartbeats its trap health.
  - Binds to 127.0.0.1 by default. Set DECOY_HOST=0.0.0.0 only inside a container
    on an isolated network.

Run locally:
  uvicorn decoy_service:app --host 127.0.0.1 --port 8081
"""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import parse_qs

import httpx
from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

BACKEND_URL = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "http://127.0.0.1:8081").rstrip("/")
DECOY_KEY = os.getenv("ARMAR_DECOY_KEY", "armar-local-decoy-key")
DECOY_HOST = os.getenv("DECOY_HOST", "127.0.0.1")
SSH_PORT = int(os.getenv("DECOY_SSH_PORT", "2222"))
HEARTBEAT_SECONDS = 10

# Synthetic credentials. This portal is a decoy and accepts nothing real.
SYNTHETIC_USER = "admin"
SYNTHETIC_PASSWORD = "armar-demo-2026"
SESSION_COOKIE = "decoy_session"
SESSION_VALUE = "synthetic-session"

TRAPS = [
    {"asset": "decoy-admin-portal", "name": "Admin Portal", "url": f"{PUBLIC_BASE_URL}/portal"},
    {"asset": "decoy-db", "name": "Decoy Database", "url": f"{PUBLIC_BASE_URL}/db"},
    {"asset": "decoy-ssh", "name": "SSH Endpoint", "url": f"tcp://127.0.0.1:{SSH_PORT}"},
]

# 100% synthetic records. Emails use the reserved .invalid domain.
SYNTHETIC_CUSTOMERS = [
    {"id": 1, "name": "Synthetic Customer 01", "email": "customer01@example.invalid", "plan": "decoy-basic"},
    {"id": 2, "name": "Synthetic Customer 02", "email": "customer02@example.invalid", "plan": "decoy-pro"},
    {"id": 3, "name": "Synthetic Customer 03", "email": "customer03@example.invalid", "plan": "decoy-basic"},
    {"id": 4, "name": "Synthetic Customer 04", "email": "customer04@example.invalid", "plan": "decoy-enterprise"},
    {"id": 5, "name": "Synthetic Customer 05", "email": "customer05@example.invalid", "plan": "decoy-pro"},
    {"id": 6, "name": "Synthetic Customer 06", "email": "customer06@example.invalid", "plan": "decoy-basic"},
]


def build_event(
    request: Request,
    event_type: str,
    asset: str,
    source: str,
    user: str | None = None,
    detail: dict | None = None,
) -> dict:
    client_ip = request.client.host if request.client else "unknown"
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event_type": event_type,
        "source": source,
        "source_ip": client_ip,
        "user": user,
        "asset": asset,
        "detail": {"is_decoy": True, **(detail or {})},
    }


async def send_event(event: dict) -> None:
    """Send one captured event to the ARMAR API. Logs a warning when the API is down."""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.post(
                f"{BACKEND_URL}/api/events/ingest",
                json={"events": [event]},
                headers={"X-Decoy-Key": DECOY_KEY},
            )
            if response.status_code >= 400:
                print(f"[decoy] event rejected ({response.status_code}): {event['event_type']}")
    except httpx.HTTPError as exc:
        print(f"[decoy] event send failed: {exc}")


async def heartbeat_loop(stop: asyncio.Event) -> None:
    async with httpx.AsyncClient(timeout=5) as client:
        while not stop.is_set():
            try:
                response = await client.post(
                    f"{BACKEND_URL}/api/decoys/heartbeat",
                    json={"traps": TRAPS},
                    headers={"X-Decoy-Key": DECOY_KEY},
                )
                if response.status_code >= 400:
                    print(f"[decoy] heartbeat rejected ({response.status_code})")
            except httpx.HTTPError as exc:
                print(f"[decoy] heartbeat failed: {exc}")
            try:
                await asyncio.wait_for(stop.wait(), timeout=HEARTBEAT_SECONDS)
            except asyncio.TimeoutError:
                pass


async def ssh_decoy_server(stop: asyncio.Event) -> None:
    """Banner-only SSH decoy. Records the connection attempt and closes."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        try:
            writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            await writer.drain()
            client_banner = b""
            try:
                client_banner = await asyncio.wait_for(reader.readline(), timeout=2)
            except asyncio.TimeoutError:
                pass
            await send_event(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "event_type": "decoy_ssh_connect",
                    "source": "honeypot-ssh",
                    "source_ip": peer[0],
                    "user": None,
                    "asset": "decoy-ssh",
                    "detail": {
                        "is_decoy": True,
                        "client_banner": client_banner.decode("utf-8", "replace").strip()[:120],
                    },
                }
            )
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - connection may already be closed
                pass

    try:
        server = await asyncio.start_server(handle, host=DECOY_HOST, port=SSH_PORT)
    except OSError as exc:
        print(f"[decoy] SSH decoy could not start on port {SSH_PORT}: {exc}")
        return
    async with server:
        await stop.wait()


@asynccontextmanager
async def lifespan(app: FastAPI):
    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(heartbeat_loop(stop)),
        asyncio.create_task(ssh_decoy_server(stop)),
    ]
    try:
        yield
    finally:
        stop.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(title="ARMAR Decoy Service", version="0.2.0", lifespan=lifespan)


def render_page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  body {{ margin: 0; font-family: system-ui, sans-serif; background: #0e1729; color: #e5e7eb; }}
  main {{ max-width: 760px; margin: 48px auto; padding: 28px; background: #16233c; border: 1px solid #263a5c; border-radius: 12px; }}
  h1 {{ margin: 0 0 4px; font-size: 22px; }}
  p.sub {{ margin: 0 0 20px; color: #93a4c0; font-size: 13px; }}
  label {{ display: block; margin: 12px 0 4px; font-size: 13px; color: #b9c6dc; }}
  input {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #2c4268; background: #0e1a30; color: #fff; }}
  button {{ margin-top: 16px; padding: 10px 18px; border: 0; border-radius: 8px; background: #22d3ee; color: #071018; font-weight: 700; cursor: pointer; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #263a5c; }}
  th {{ color: #93a4c0; font-weight: 600; }}
  .error {{ margin-top: 12px; padding: 8px 12px; border-radius: 8px; background: rgba(248,113,113,.12); border: 1px solid rgba(248,113,113,.4); color: #fca5a5; font-size: 13px; }}
  .hint {{ margin-top: 18px; font-size: 12px; color: #7f93b3; }}
  a {{ color: #22d3ee; }}
  code {{ background: #0e1a30; padding: 2px 6px; border-radius: 5px; }}
</style>
</head>
<body><main>{body}</main></body>
</html>"""


def login_page(error: str = "") -> str:
    message = f'<div class="error">{error}</div>' if error else ""
    body = f"""
<h1>ARMAR Admin Console</h1>
<p class="sub">Internal administration portal</p>
{message}
<form method="post" action="/portal/login">
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="off">
  <label for="password">Password</label>
  <input id="password" name="password" type="password">
  <button type="submit">Sign in</button>
</form>
<p class="hint">Decoy portal for the ARMAR demo. All data is synthetic. Demo credentials: <code>admin</code> / <code>armar-demo-2026</code></p>
"""
    return render_page("ARMAR Admin Console", body)


def dashboard_page() -> str:
    rows = "".join(
        f"<tr><td>{item['id']}</td><td>{item['name']}</td><td>{item['email']}</td><td>{item['plan']}</td></tr>"
        for item in SYNTHETIC_CUSTOMERS
    )
    body = f"""
<h1>Administration Dashboard</h1>
<p class="sub">Synthetic records only. This is a decoy.</p>
<table>
  <thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Plan</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
<p class="hint">Decoy data API: <a href="/db/api/customers">/db/api/customers</a></p>
"""
    return render_page("ARMAR Admin Dashboard", body)


@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    body = """
<h1>ARMAR Decoy Range</h1>
<p class="sub">Isolated traps. Synthetic credentials and synthetic data only.</p>
<ul>
  <li><a href="/portal">Admin Portal</a> — fake admin login</li>
  <li><a href="/db/api/customers">Decoy Database API</a> — fake customer records</li>
  <li>SSH endpoint — banner-only listener on TCP port 2222</li>
</ul>
<p class="hint">Every interaction is captured and sent to the ARMAR agent workflow.</p>
"""
    return render_page("ARMAR Decoy Range", body)


@app.get("/portal", response_class=HTMLResponse)
async def portal(request: Request, background: BackgroundTasks) -> HTMLResponse:
    background.add_task(
        send_event,
        build_event(request, "decoy_portal_view", "decoy-admin-portal", "honeypot-admin-portal"),
    )
    return HTMLResponse(login_page())


@app.post("/portal/login")
async def portal_login(request: Request, background: BackgroundTasks):
    raw_body = (await request.body()).decode("utf-8", "replace")
    form = {key: values[0] for key, values in parse_qs(raw_body).items() if values}
    username = (form.get("username") or "").strip()[:64]
    password = form.get("password") or ""
    matches = username == SYNTHETIC_USER and password == SYNTHETIC_PASSWORD

    background.add_task(
        send_event,
        build_event(
            request,
            "decoy_login_attempt",
            "decoy-admin-portal",
            "honeypot-admin-portal",
            user=username or None,
            detail={"password_length": len(password), "matched_synthetic_credential": matches},
        ),
    )

    if not matches:
        return HTMLResponse(login_page("Invalid username or password."), status_code=401)

    background.add_task(
        send_event,
        build_event(
            request,
            "decoy_login_success",
            "decoy-admin-portal",
            "honeypot-admin-portal",
            user=username,
            detail={"synthetic_credential": True},
        ),
    )
    response = RedirectResponse(url="/portal/dashboard", status_code=303)
    response.set_cookie(SESSION_COOKIE, SESSION_VALUE, httponly=True)
    return response


@app.get("/portal/dashboard", response_class=HTMLResponse)
async def portal_dashboard(request: Request, background: BackgroundTasks) -> HTMLResponse:
    if request.cookies.get(SESSION_COOKIE) != SESSION_VALUE:
        return RedirectResponse(url="/portal", status_code=303)
    background.add_task(
        send_event,
        build_event(
            request,
            "decoy_portal_view",
            "decoy-admin-portal",
            "honeypot-admin-portal",
            user=SYNTHETIC_USER,
            detail={"page": "/portal/dashboard"},
        ),
    )
    return HTMLResponse(dashboard_page())


@app.get("/db", response_class=HTMLResponse)
async def decoy_db_home(request: Request, background: BackgroundTasks) -> HTMLResponse:
    background.add_task(
        send_event,
        build_event(request, "decoy_portal_view", "decoy-db", "honeypot-decoy-db"),
    )
    body = """
<h1>Decoy Database</h1>
<p class="sub">Synthetic records only.</p>
<p>Try the API: <a href="/db/api/customers?limit=3">/db/api/customers?limit=3</a></p>
"""
    return HTMLResponse(render_page("Decoy Database", body))


@app.get("/db/api/customers")
async def decoy_db_customers(request: Request, background: BackgroundTasks, limit: int = 6) -> JSONResponse:
    safe_limit = max(1, min(limit, len(SYNTHETIC_CUSTOMERS)))
    rows = SYNTHETIC_CUSTOMERS[:safe_limit]
    background.add_task(
        send_event,
        build_event(
            request,
            "decoy_data_access",
            "decoy-db",
            "honeypot-decoy-db",
            detail={"query": "customers.list", "rows_returned": len(rows), "limit": safe_limit},
        ),
    )
    return JSONResponse({"synthetic": True, "rows": rows})
