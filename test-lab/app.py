"""NexusMart — isolated demo ecommerce store, intentionally vulnerable, protected by ARMAR.

Runs independently on http://localhost:3001 using synthetic records ONLY.
Safety guarantees:
- No real OS command execution (command-injection sink is a non-executing detector).
- No host filesystem reads (path-traversal sink reads an in-memory virtual map).
- No executable file storage on disk (upload handler inspects metadata in memory).
- No real credentials or production database access.
- Real ARMAR defense sync: approved IP blocks (403), rate limits (429), and
  session revocations (401) are enforced locally when pushed by ARMAR backend.
- Every suspicious request emits real security telemetry to the ARMAR backend.
"""

from __future__ import annotations

import asyncio
import html
import os
import re
import sqlite3
import time
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

ARMAR_API_URL = os.getenv("ARMAR_API_URL", "http://127.0.0.1:8000").rstrip("/")
ARMAR_KEY = os.getenv("ARMAR_DECOY_KEY", "armar-local-decoy-key")
LAB_ASSET = "vuln-test-lab"
LAB_NAME = "NexusMart Demo Ecommerce Store"
STORE_NAME = "NexusMart"
LAB_PUBLIC_URL = os.getenv("LAB_PUBLIC_URL", "http://localhost:3001")
ARMAR_DASHBOARD_URL = os.getenv("ARMAR_DASHBOARD_URL", "http://localhost:3000")
DB_PATH = Path(os.getenv("LAB_DB_PATH", str(Path(__file__).parent / "lab.db")))

# Active defense controls pushed by ARMAR Defense Agent (strictly scoped to this site).
ACTIVE_CONTROLS: dict[str, Any] = {
    "blocked_ips": set(),
    "rate_limited_ips": set(),
    "terminated_sessions": set(),
    "updated_at": None,
}
REQUEST_WINDOWS: dict[str, list[float]] = defaultdict(list)
RATE_LIMITED_WINDOWS: dict[str, list[float]] = defaultdict(list)
FAILED_LOGINS: dict[str, int] = defaultdict(int)
CARTS: dict[str, dict[int, int]] = defaultdict(dict)
EVENTS_SENT = 0
LAST_PUSH_OK: bool | None = None
LAST_PUSH_ERROR: str | None = None

# In-memory virtual files ONLY (never reads host filesystem).
VIRTUAL_FILES: dict[str, str] = {
    "welcome.txt": "NexusMart Store Guide (Synthetic Data Only)",
    "policy.txt": "Synthetic Store Security Policy v1.0",
    "handbook.txt": "Store Demo Handbook — No real PII.",
}

# Safe detection regexes for telemetry tagging (never executed).
SQLI_RE = re.compile(r"(\bunion\s+select\b|\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1|\bdrop\s+table\b|--|;\s*select\b|sqli[_-]?test)", re.I)
XSS_RE = re.compile(r"(<\s*script\b|javascript:|onerror\s*=|onload\s*=|xss[_-]?test)", re.I)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini|path[_-]?traversal[_-]?test)", re.I)
CMDI_RE = re.compile(r"(;\s*\w+|\|\s*\w+|&&\s*\w+|`[^`]+`|\$\(|whoami|cat\s+/etc|cmdi[_-]?test)", re.I)
SUSPICIOUS_EXTS = {".php", ".sh", ".exe", ".bat", ".ps1", ".jsp", ".py", ".html", ".svg"}
PROBE_PATHS = {"/wp-admin", "/wp-login.php", "/.env", "/phpmyadmin", "/backup.zip", "/config.php", "/.git/config"}

SEED_PRODUCTS: list[tuple[int, str, str, int, str, float, int]] = [
    (1, "AeroPods Pro Earbuds", "Audio", 4499, "Active noise cancelling, 36h battery, USB-C fast charge.", 4.6, 34),
    (2, "Nimbus Smart Watch", "Wearables", 6999, "AMOLED display, SpO2 and heart-rate tracking, 7-day battery.", 4.4, 21),
    (3, "Trailblazer Running Shoes", "Footwear", 3299, "Lightweight mesh upper with responsive foam midsole.", 4.5, 48),
    (4, "Urban Canvas Backpack", "Accessories", 1899, "Water-resistant 22L pack with padded laptop sleeve.", 4.3, 65),
    (5, "BluePeak Bluetooth Speaker", "Audio", 2799, "IPX7 waterproof speaker with 16W stereo output.", 4.5, 27),
    (6, "Velvet Blend Coffee Maker", "Kitchen", 5499, "12-cup drip brewer with keep-warm plate and timer.", 4.2, 18),
    (7, "Solaris Power Bank 20000", "Mobile", 2199, "20000mAh power bank, 22.5W fast charging, dual output.", 4.7, 52),
    (8, "Lumina Study Lamp", "Home", 1299, "Eye-care LED desk lamp with 3 colour modes and dimmer.", 4.4, 40),
]

SEED_ORDERS: list[tuple[int, str, str, int, str, str]] = [
    (1001, "alice_demo", "AeroPods Pro Earbuds x1, Lumina Study Lamp x1", 5798, "Delivered", "2026-12-10T10:15:00+00:00"),
    (1002, "alice_demo", "Urban Canvas Backpack x2", 3798, "Shipped", "2026-12-18T14:40:00+00:00"),
    (1003, "bob_demo", "Nimbus Smart Watch x1", 6999, "Delivered", "2026-12-08T09:05:00+00:00"),
    (1004, "admin_demo", "Solaris Power Bank 20000 x1, BluePeak Bluetooth Speaker x1", 4998, "Processing", "2026-12-20T17:25:00+00:00"),
]

PRODUCT_COLORS = ["#0f766e", "#7c3aed", "#b45309", "#be123c", "#1d4ed8", "#4d7c0f", "#0e7490", "#9333ea"]

STYLE = """
*{box-sizing:border-box}
body{margin:0;font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#f6f7fb;color:#111827}
a{color:inherit;text-decoration:none}
.armar-bar{background:#04231c;color:#a7f3d0;font-size:12px;letter-spacing:.04em;padding:7px 18px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;border-bottom:2px solid #10b981}
.armar-bar a{color:#6ee7b7;font-weight:700}
header.store{background:#ffffff;border-bottom:1px solid #e5e7eb;position:sticky;top:0;z-index:20}
.topline{max-width:1120px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
.brand{font-size:22px;font-weight:800;color:#0f766e;letter-spacing:-.02em;display:flex;align-items:center;gap:8px}
.brand span{background:#0f766e;color:#fff;border-radius:8px;padding:3px 8px;font-size:13px}
.searchbox{flex:1;min-width:220px;display:flex;gap:6px}
.searchbox input{flex:1;padding:9px 13px;border:1px solid #d1d5db;border-radius:8px;font-size:14px;outline:none}
.searchbox input:focus{border-color:#0f766e}
.searchbox button{background:#0f766e;color:#fff;border:0;border-radius:8px;padding:9px 16px;font-weight:700;cursor:pointer}
.links{display:flex;gap:14px;font-size:14px;font-weight:600;color:#374151;align-items:center}
.links a:hover{color:#0f766e}
.cart-count{background:#f59e0b;color:#111827;border-radius:99px;padding:1px 7px;font-size:11px;font-weight:800;margin-left:4px}
.hero{background:linear-gradient(120deg,#0f766e,#0f172a);color:#fff;padding:38px 20px}
.hero-in{max-width:1120px;margin:0 auto;display:flex;justify-content:space-between;gap:18px;flex-wrap:wrap;align-items:center}
.hero h1{margin:0 0 8px;font-size:32px;letter-spacing:-.02em}
.hero p{margin:0;color:#ccfbf1;max-width:560px;line-height:1.5}
.hero .cta{background:#fbbf24;color:#111827;font-weight:800;padding:11px 18px;border-radius:9px;display:inline-block;white-space:nowrap}
.wrap{max-width:1120px;margin:24px auto;padding:0 20px}
.section-title{font-size:19px;font-weight:800;margin:0 0 14px;display:flex;justify-content:space-between;align-items:baseline}
.section-title small{font-size:12px;color:#6b7280;font-weight:600}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:16px}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:14px;overflow:hidden;box-shadow:0 1px 2px rgba(0,0,0,.04);display:flex;flex-direction:column}
.thumb{height:140px;display:flex;align-items:center;justify-content:center;font-size:46px;font-weight:800;color:#fff;letter-spacing:-.04em}
.card-body{padding:13px 14px 15px;display:flex;flex-direction:column;gap:6px;flex:1}
.cat{font-size:11px;font-weight:700;color:#0f766e;text-transform:uppercase;letter-spacing:.06em}
.name{font-size:15px;font-weight:700;line-height:1.3}
.desc{font-size:12.5px;color:#6b7280;line-height:1.45}
.price{font-size:18px;font-weight:800;color:#111827}
.rating{font-size:12px;color:#b45309;font-weight:700}
.card-actions{margin-top:auto;display:flex;gap:8px;padding-top:6px}
.btn{background:#0f766e;color:#fff;border:0;border-radius:8px;padding:9px 14px;font-weight:700;font-size:13px;cursor:pointer;display:inline-block;text-align:center}
.btn:hover{background:#115e59}
.btn.alt{background:#fff;color:#0f766e;border:1px solid #0f766e}
.btn.amber{background:#f59e0b;color:#111827}
.btn.red{background:#b91c1c}
.btn.sm{padding:6px 10px;font-size:12px}
.panel{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:22px;max-width:720px;margin:22px auto}
.panel h1,.panel h2{margin-top:0}
label{display:block;font-size:13px;font-weight:700;color:#374151;margin:12px 0 5px}
input[type=text],input[type=password],input[type=email],input[type=number],textarea,select{width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;font-size:14px;background:#fff;color:#111827}
textarea{min-height:90px}
table.orders{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:12px}
table.orders th,table.orders td{text-align:left;padding:10px;border-bottom:1px solid #e5e7eb}
table.orders th{color:#6b7280;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em}
.notice{border-radius:10px;padding:11px 14px;font-size:13.5px;margin:12px 0;font-weight:600}
.notice.warn{background:#fef3c7;color:#92400e;border:1px solid #fcd34d}
.notice.err{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}
.notice.ok{background:#d1fae5;color:#065f46;border:1px solid #6ee7b7}
.tags{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.tag{background:#f3f4f6;color:#374151;border-radius:99px;padding:4px 10px;font-size:11.5px;font-weight:600}
code,pre{background:#f3f4f6;padding:2px 6px;border-radius:5px;color:#0f766e;font-size:12.5px}
footer.store{margin-top:34px;background:#0f172a;color:#94a3b8;padding:24px 20px;font-size:12.5px}
footer.store .fin{max-width:1120px;margin:0 auto;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
footer.store a{color:#6ee7b7;font-weight:700}
meter,progress{width:100%}
"""


def init_lab_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """CREATE TABLE IF NOT EXISTS lab_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            email TEXT NOT NULL,
            notes TEXT NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS contact_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS upload_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            extension TEXT NOT NULL,
            flagged INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price INTEGER NOT NULL,
            description TEXT NOT NULL,
            rating REAL NOT NULL,
            stock INTEGER NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS store_orders (
            order_id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            items TEXT NOT NULL,
            total INTEGER NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        )"""
    )
    if cur.execute("SELECT COUNT(*) FROM lab_users").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO lab_users (username, password, role, email, notes) VALUES (?, ?, ?, ?, ?)",
            [
                ("alice_demo", "demo123", "employee", "alice@synthetic.local", "Synthetic profile #1"),
                ("bob_demo", "password", "finance", "bob@synthetic.local", "Synthetic profile #2 (confidential demo note)"),
                ("admin_demo", "admin123", "admin", "admin@synthetic.local", "Synthetic admin account — LAB ONLY"),
            ],
        )
    if cur.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO products (id, name, category, price, description, rating, stock) VALUES (?, ?, ?, ?, ?, ?, ?)",
            SEED_PRODUCTS,
        )
    if cur.execute("SELECT COUNT(*) FROM store_orders").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO store_orders (order_id, username, items, total, status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            SEED_ORDERS,
        )
    conn.commit()
    conn.close()


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def push_telemetry(
    event_type: str,
    source_ip: str,
    method: str,
    endpoint: str,
    severity_hint: str = "medium",
    user: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Send real captured HTTP security events to ARMAR backend."""
    global EVENTS_SENT, LAST_PUSH_OK, LAST_PUSH_ERROR
    payload = {
        "events": [
            {
                "timestamp": utc_iso(),
                "event_type": event_type,
                "source": "nexusmart-store-middleware",
                "source_ip": source_ip,
                "user": user,
                "asset": LAB_ASSET,
                "detail": {
                    "destination_website": LAB_PUBLIC_URL,
                    "http_method": method,
                    "endpoint": endpoint,
                    "severity_hint": severity_hint,
                    "is_decoy": False,
                    **(detail or {}),
                },
            }
        ]
    }
    # ARMAR runs Gemini analysis during ingest, so a push can take several seconds.
    # Allow enough time and retry once so real events are never dropped on a slow LLM call.
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.post(
                    f"{ARMAR_API_URL}/api/events/ingest",
                    headers={"X-Decoy-Key": ARMAR_KEY},
                    json=payload,
                )
                LAST_PUSH_OK = resp.status_code < 400
                if LAST_PUSH_OK:
                    EVENTS_SENT += 1
                    LAST_PUSH_ERROR = None
                    return
                LAST_PUSH_ERROR = f"HTTP {resp.status_code}"
                return
        except Exception as exc:
            last_exc = exc
            if attempt == 0:
                await asyncio.sleep(0.5)
    LAST_PUSH_OK = False
    LAST_PUSH_ERROR = (str(last_exc) or type(last_exc).__name__)[:120]


def queue_telemetry(*args: Any, **kwargs: Any) -> None:
    """Fire-and-forget telemetry push so storefront responses stay fast."""
    asyncio.create_task(push_telemetry(*args, **kwargs))


async def heartbeat_loop() -> None:
    while True:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                await client.post(
                    f"{ARMAR_API_URL}/api/decoys/heartbeat",
                    headers={"X-Decoy-Key": ARMAR_KEY},
                    json={"traps": [{"asset": LAB_ASSET, "name": LAB_NAME, "url": LAB_PUBLIC_URL}]},
                )
        except Exception:
            pass
        await asyncio.sleep(10)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_lab_db()
    task = asyncio.create_task(heartbeat_loop())
    yield
    task.cancel()


app = FastAPI(title=LAB_NAME, version="2.0.0", lifespan=lifespan)


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-armar-test-source-ip")
    if fwd:
        return fwd.strip()[:64]
    return request.client.host if request.client else "127.0.0.1"


def _user(request: Request) -> str | None:
    return request.cookies.get("lab_user") or None


def _cart_key(request: Request) -> str:
    return _user(request) or f"guest:{_client_ip(request)}"


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "").lower()


@app.middleware("http")
async def armar_defense_middleware(request: Request, call_next):
    path = request.url.path
    # Always allow ARMAR health/control endpoints so ARMAR can inspect or unblock.
    if path.startswith("/armar/"):
        return await call_next(request)

    ip = _client_ip(request)
    session_id = request.cookies.get("lab_session") or request.headers.get("x-lab-session")

    # Enforce REAL approved blocks pushed by ARMAR Defense Agent (HTTP 403).
    if ip in ACTIVE_CONTROLS["blocked_ips"]:
        if _wants_html(request):
            return HTMLResponse(
                status_code=403,
                content=store_shell(
                    "Access Blocked",
                    """<div class="panel"><h1>403 — Access Blocked</h1>
                    <div class="notice err">This request was blocked by <strong>ARMAR Active Defense</strong> after human approval.</div>
                    <p>Your IP address is temporarily blocked for this store. Contact the store administrator if you believe this is a mistake.</p></div>""",
                ),
            )
        return JSONResponse(
            status_code=403,
            content={
                "error": "Forbidden",
                "enforced_by": "ARMAR Defense Agent",
                "action": "block_source_ip",
                "source_ip": ip,
            },
        )

    if session_id and session_id in ACTIVE_CONTROLS["terminated_sessions"]:
        resp = JSONResponse(
            status_code=401,
            content={"error": "Session terminated by ARMAR Defense Agent", "action": "terminate_session"},
        )
        resp.delete_cookie("lab_session")
        resp.delete_cookie("lab_user")
        return resp

    now = time.time()
    # Apply approved rate limit if active for this IP (HTTP 429 after 3 requests / 10s).
    if ip in ACTIVE_CONTROLS["rate_limited_ips"]:
        bucket = [t for t in RATE_LIMITED_WINDOWS[ip] if now - t < 10.0]
        bucket.append(now)
        RATE_LIMITED_WINDOWS[ip] = bucket
        if len(bucket) > 3:
            # First blocked request in each window emits real telemetry to ARMAR.
            if len(bucket) == 4:
                asyncio.create_task(
                    push_telemetry(
                        "rate_limit_exceeded",
                        ip,
                        request.method,
                        path,
                        severity_hint="high",
                        detail={"enforced": True, "category": "enforced_rate_limit"},
                    )
                )
            return JSONResponse(
                status_code=429,
                content={
                    "error": "Too Many Requests",
                    "enforced_by": "ARMAR Defense Agent",
                    "action": "rate_limit_source_ip",
                    "retry_after_seconds": 10,
                },
                headers={"Retry-After": "10"},
            )

    # Track general request frequency for missing-rate-limit detection.
    win = [t for t in REQUEST_WINDOWS[ip] if now - t < 10.0]
    win.append(now)
    REQUEST_WINDOWS[ip] = win
    if len(win) == 12:
        asyncio.create_task(
            push_telemetry(
                "rate_limit_exceeded",
                ip,
                request.method,
                path,
                severity_hint="medium",
                detail={"requests_in_10s": len(win), "category": "missing_rate_limiting"},
            )
        )

    if path in PROBE_PATHS:
        asyncio.create_task(
            push_telemetry(
                "directory_probe",
                ip,
                request.method,
                path,
                severity_hint="medium",
                detail={"category": "directory_probe", "target_path": path, "owasp": "A05:2021"},
            )
        )

    response = await call_next(request)
    # Intentionally weak security header configuration for controlled misconfiguration check (LAB ONLY).
    response.headers["X-Powered-By"] = "NexusMart-Debug/1.0 (Intentionally Vulnerable Demo)"
    response.headers["X-Protected-By"] = "ARMAR Active Defense"
    response.headers["X-Lab-Isolation"] = "synthetic-only-localhost-3001"
    return response


def _cart_qty(request: Request) -> int:
    return sum(CARTS[_cart_key(request)].values())


def store_shell(title: str, body: str, request: Request | None = None) -> str:
    user = _user(request) if request is not None else None
    qty = _cart_qty(request) if request is not None else 0
    account_label = f"Hi, {html.escape(user)}" if user else "Login"
    account_href = "/account" if user else "/login"
    content = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{html.escape(title)} — {STORE_NAME}</title>
<style>{STYLE}</style></head>
<body>
<div class="armar-bar">
  <span>DEMO STORE · Synthetic products &amp; orders only · Protected by <strong>ARMAR Active Defense</strong></span>
  <span><a href="{html.escape(LAB_PUBLIC_URL)}/armar/status">Protection status</a> · <a href="{html.escape(ARMAR_DASHBOARD_URL)}">ARMAR Dashboard ↗</a></span>
</div>
<header class="store">
  <div class="topline">
    <a class="brand" href="/"><span>N</span>{STORE_NAME}</a>
    <form class="searchbox" action="/search" method="get">
      <input name="q" placeholder="Search for products, brands and more..." value=""/>
      <button type="submit">Search</button>
    </form>
    <div class="links">
      <a href="/">Home</a>
      <a href="/cart">Cart<span class="cart-count">{qty}</span></a>
      <a href="{account_href}">{account_label}</a>
      <a href="/admin">Admin</a>
    </div>
  </div>
</header>
{body}
<footer class="store">
  <div class="fin">
    <span>© 2026 {STORE_NAME} — isolated demo ecommerce store. All data is synthetic.</span>
    <span>Monitored in real time by <a href="{html.escape(ARMAR_DASHBOARD_URL)}">ARMAR</a> · support: <a href="/contact">Contact</a> · <a href="/login">Login</a></span>
  </div>
</footer>
</body></html>"""
    return content


def _html(body: str, request: Request, title: str, status_code: int = 200) -> HTMLResponse:
    return HTMLResponse(store_shell(title, body, request), status_code=status_code)


def _product_card(row: tuple[Any, ...]) -> str:
    pid, name, category, price, desc, rating, stock = row
    color = PRODUCT_COLORS[(int(pid) - 1) % len(PRODUCT_COLORS)]
    initial = html.escape(str(name)[:1].upper())
    return f"""<div class="card">
      <a class="thumb" style="background:linear-gradient(135deg,{color},#0f172a)" href="/product/{pid}">{initial}</a>
      <div class="card-body">
        <div class="cat">{html.escape(str(category))}</div>
        <a class="name" href="/product/{pid}">{html.escape(str(name))}</a>
        <div class="desc">{html.escape(str(desc))}</div>
        <div class="rating">★ {float(rating):.1f} · {int(stock)} in stock</div>
        <div class="price">₹{int(price):,}</div>
        <div class="card-actions">
          <a class="btn sm" href="/product/{pid}">View</a>
          <form method="post" action="/cart/add" style="flex:1">
            <input type="hidden" name="product_id" value="{pid}"/>
            <button class="btn alt sm" type="submit" style="width:100%">Add to Cart</button>
          </form>
        </div>
      </div>
    </div>"""


def _fetch_products(q: str | None = None) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(DB_PATH)
    if q:
        rows = conn.execute(
            "SELECT id, name, category, price, description, rating, stock FROM products "
            "WHERE name LIKE ? OR description LIKE ? OR category LIKE ? ORDER BY id",
            (f"%{q}%", f"%{q}%", f"%{q}%"),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, name, category, price, description, rating, stock FROM products ORDER BY id"
        ).fetchall()
    conn.close()
    return rows


# --- ARMAR Integration Endpoints (never blocked by middleware) ---
@app.get("/armar/health")
def armar_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "name": LAB_NAME,
        "site": "nexusmart-ecommerce",
        "asset": LAB_ASSET,
        "url": LAB_PUBLIC_URL,
        "telemetry_connected": LAST_PUSH_OK,
        "telemetry_last_error": LAST_PUSH_ERROR,
        "events_sent": EVENTS_SENT,
        "blocked_ips_count": len(ACTIVE_CONTROLS["blocked_ips"]),
        "rate_limited_ips_count": len(ACTIVE_CONTROLS["rate_limited_ips"]),
        "terminated_sessions_count": len(ACTIVE_CONTROLS["terminated_sessions"]),
        "timestamp": utc_iso(),
    }


@app.get("/armar/status", response_class=HTMLResponse)
def armar_status(request: Request):
    blocked = sorted(ACTIVE_CONTROLS["blocked_ips"])
    limited = sorted(ACTIVE_CONTROLS["rate_limited_ips"])
    body = f"""<div class="panel">
      <h1>Protection Status — {STORE_NAME}</h1>
      <div class="notice ok">Protected by ARMAR Active Defense · Real application-level enforcement</div>
      <table class="orders">
        <tr><th>Telemetry link</th><td>{"Connected" if LAST_PUSH_OK else "Waiting for ARMAR"}</td></tr>
        <tr><th>Events sent to ARMAR</th><td>{EVENTS_SENT}</td></tr>
        <tr><th>Blocked IPs (HTTP 403)</th><td>{len(blocked)} {html.escape(", ".join(blocked))}</td></tr>
        <tr><th>Rate-limited IPs (HTTP 429)</th><td>{len(limited)} {html.escape(", ".join(limited))}</td></tr>
        <tr><th>Controls updated</th><td>{html.escape(str(ACTIVE_CONTROLS["updated_at"] or "never"))}</td></tr>
      </table>
      <p style="margin-top:16px"><a class="btn" href="{html.escape(ARMAR_DASHBOARD_URL)}">Open ARMAR Dashboard ↗</a></p>
    </div>"""
    return _html(body, request, "Protection Status")


@app.post("/armar/controls")
def update_armar_controls(payload: dict[str, Any], x_decoy_key: str | None = Header(default=None)) -> dict[str, Any]:
    if not x_decoy_key or x_decoy_key != ARMAR_KEY:
        raise HTTPException(status_code=401, detail="Invalid ARMAR control key")
    ACTIVE_CONTROLS["blocked_ips"] = set(payload.get("blocked_ips") or [])
    ACTIVE_CONTROLS["rate_limited_ips"] = set(payload.get("rate_limited_ips") or [])
    ACTIVE_CONTROLS["terminated_sessions"] = set(payload.get("terminated_sessions") or [])
    ACTIVE_CONTROLS["updated_at"] = utc_iso()
    return {"ok": True, "applied": {k: list(v) if isinstance(v, set) else v for k, v in ACTIVE_CONTROLS.items()}}


@app.get("/armar/controls")
def read_armar_controls(x_decoy_key: str | None = Header(default=None)) -> dict[str, Any]:
    if not x_decoy_key or x_decoy_key != ARMAR_KEY:
        raise HTTPException(status_code=401, detail="Invalid ARMAR control key")
    return {k: list(v) if isinstance(v, set) else v for k, v in ACTIVE_CONTROLS.items()}


# --- Storefront ---
@app.get("/", response_class=HTMLResponse)
def homepage(request: Request):
    rows = _fetch_products()
    cards = "".join(_product_card(r) for r in rows)
    body = f"""
    <section class="hero"><div class="hero-in">
      <div>
        <h1>Everything you love, delivered fast.</h1>
        <p>Shop electronics, audio, wearables and home essentials on {STORE_NAME}. A realistic demo storefront protected in real time by ARMAR's AI security agents.</p>
      </div>
      <a class="cta" href="#products">Shop now →</a>
    </div></section>
    <div class="wrap">
      <div class="section-title" id="products">Trending products <small>{len(rows)} products · synthetic catalog</small></div>
      <div class="grid">{cards}</div>
      <div class="panel" style="max-width:none;margin-top:26px">
        <h2 style="font-size:16px;margin-bottom:6px">Try a realistic store flow</h2>
        <p style="margin:0;color:#4b5563;font-size:13.5px">Search products, sign in with a demo account (<code>alice_demo</code> / <code>demo123</code>), add items to cart and place an order. Suspicious requests are detected by ARMAR and enforced at this store's edge.</p>
        <div class="tags">
          <a class="tag" href="/search?q=watch">Search: watch</a>
          <a class="tag" href="/login">Store login</a>
          <a class="tag" href="/cart">Cart</a>
          <a class="tag" href="/account">My orders</a>
          <a class="tag" href="/contact">Contact</a>
        </div>
      </div>
    </div>"""
    return _html(body, request, "Shop")


@app.get("/product/{product_id}", response_class=HTMLResponse)
def product_page(product_id: int, request: Request):
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT id, name, category, price, description, rating, stock FROM products WHERE id = ?",
        (product_id,),
    ).fetchone()
    conn.close()
    if not row:
        return _html('<div class="panel"><h1>Product not found</h1><p><a class="btn" href="/">Back to store</a></p></div>', request, "Not found", 404)
    pid, name, category, price, desc, rating, stock = row
    color = PRODUCT_COLORS[(int(pid) - 1) % len(PRODUCT_COLORS)]
    body = f"""<div class="wrap"><div class="panel" style="max-width:900px">
      <div style="display:flex;gap:24px;flex-wrap:wrap">
        <div style="flex:1;min-width:220px;height:240px;border-radius:14px;background:linear-gradient(135deg,{color},#0f172a);display:flex;align-items:center;justify-content:center;color:#fff;font-size:72px;font-weight:800">{html.escape(str(name)[:1])}</div>
        <div style="flex:1.4;min-width:250px">
          <div class="cat">{html.escape(str(category))}</div>
          <h1 style="margin:4px 0 8px;font-size:24px">{html.escape(str(name))}</h1>
          <div class="rating">★ {float(rating):.1f} · {int(stock)} in stock</div>
          <p style="color:#4b5563;line-height:1.55">{html.escape(str(desc))}</p>
          <div class="price" style="font-size:26px;margin:10px 0 16px">₹{int(price):,}</div>
          <form method="post" action="/cart/add" style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <input type="hidden" name="product_id" value="{pid}"/>
            <input type="number" name="qty" value="1" min="1" max="10" style="width:80px"/>
            <button class="btn amber" type="submit">Add to Cart</button>
            <a class="btn alt" href="/cart">Go to Cart</a>
          </form>
        </div>
      </div>
    </div></div>"""
    return _html(body, request, str(name))


@app.get("/search", response_class=HTMLResponse)
async def search_page(request: Request, q: str = Query(default="")):
    ip = _client_ip(request)
    findings: list[str] = []
    if q and SQLI_RE.search(q):
        findings.append("SQL Injection pattern detected by the store's security sensor (OWASP A03).")
        queue_telemetry(
            "sql_injection_attempt", ip, "GET", "/search", severity_hint="high",
            detail={"category": "sql_injection", "query_length": len(q), "owasp": "A03:2021"},
        )
    if q and XSS_RE.search(q):
        findings.append("XSS pattern detected and safely escaped (OWASP A03).")
        queue_telemetry(
            "xss_attempt", ip, "GET", "/search", severity_hint="high",
            detail={"category": "xss", "query_length": len(q), "owasp": "A03:2021"},
        )

    safe_q = html.escape(q)
    if q and (SQLI_RE.search(q) or XSS_RE.search(q)):
        rows = _fetch_products()  # Lab-safe "matched everything" result, data is synthetic.
    else:
        rows = _fetch_products(q) if q else _fetch_products()
    cards = "".join(_product_card(r) for r in rows) or '<div class="panel">No products matched your search.</div>'
    banners = "".join(f'<div class="notice warn">{html.escape(f)}</div>' for f in findings)
    body = f"""<div class="wrap">
      <div class="section-title">Search results for "{safe_q or 'all products'}" <small>{len(rows)} result(s)</small></div>
      {banners}
      <div class="grid">{cards}</div>
    </div>"""
    return _html(body, request, "Search")


@app.get("/cart", response_class=HTMLResponse)
def cart_page(request: Request):
    cart = CARTS[_cart_key(request)]
    conn = sqlite3.connect(DB_PATH)
    items_html = []
    total = 0
    for pid, qty in cart.items():
        row = conn.execute(
            "SELECT id, name, price, category FROM products WHERE id = ?", (pid,)
        ).fetchone()
        if not row:
            continue
        line = int(row[2]) * int(qty)
        total += line
        items_html.append(
            f'<tr><td><a href="/product/{row[0]}"><strong>{html.escape(str(row[1]))}</strong></a></td>'
            f'<td>{int(qty)}</td><td>₹{int(row[2]):,}</td><td>₹{line:,}</td></tr>'
        )
    conn.close()
    if items_html:
        body = f"""<div class="wrap"><div class="panel">
          <h1>Your Cart</h1>
          <table class="orders"><tr><th>Product</th><th>Qty</th><th>Price</th><th>Line total</th></tr>
          {''.join(items_html)}
          <tr><td colspan="3" style="text-align:right"><strong>Total</strong></td><td><strong>₹{total:,}</strong></td></tr></table>
          <form method="post" action="/checkout" style="margin-top:18px;display:flex;gap:10px;flex-wrap:wrap">
            <input type="text" name="coupon" placeholder="Coupon code (optional)" style="flex:1;min-width:180px"/>
            <button class="btn amber" type="submit">Place Order</button>
            <a class="btn alt" href="/">Continue Shopping</a>
          </form>
          <p style="font-size:12.5px;color:#6b7280;margin-top:10px">Orders require store login. Demo login: <code>alice_demo</code> / <code>demo123</code>.</p>
        </div></div>"""
    else:
        body = '<div class="panel"><h1>Your Cart is empty</h1><p><a class="btn" href="/">Start shopping</a></p></div>'
    return _html(body, request, "Cart")


@app.post("/cart/add")
async def cart_add(request: Request, product_id: int = Form(...), qty: int = Form(default=1)):
    key = _cart_key(request)
    qty = max(1, min(10, qty))
    current = CARTS[key].get(product_id, 0)
    CARTS[key][product_id] = min(10, current + qty)
    if _wants_html(request):
        return RedirectResponse(url="/cart", status_code=303)
    return {"ok": True, "product_id": product_id, "cart": CARTS[key]}


@app.get("/api/products")
def api_products(q: str | None = None) -> dict[str, Any]:
    rows = _fetch_products(q)
    return {
        "count": len(rows),
        "products": [
            {"id": r[0], "name": r[1], "category": r[2], "price": r[3], "rating": r[5], "stock": r[6]}
            for r in rows
        ],
        "synthetic": True,
    }


@app.get("/api/orders/{order_id}")
async def api_get_order(order_id: int, request: Request):
    ip = _client_ip(request)
    user = _user(request)
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT order_id, username, items, total, status, created_at FROM store_orders WHERE order_id = ?",
        (order_id,),
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Synthetic order not found")
    # Intentional IDOR sink (LAB ONLY): any visitor can read another user's synthetic order.
    if user != row[1]:
        queue_telemetry(
            "idor_attempt", ip, "GET", f"/api/orders/{order_id}", severity_hint="high",
            user=user,
            detail={"category": "idor", "requested_id": order_id, "owner": row[1], "owasp": "A01:2021"},
        )
    return {
        "order_id": row[0], "username": row[1], "items": row[2], "total": row[3],
        "status": row[4], "created_at": row[5], "synthetic": True,
    }


# --- Auth ---
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    body = """<div class="panel">
      <h1>Sign in</h1>
      <p style="color:#4b5563">Demo store accounts are synthetic: <code>alice_demo</code> / <code>demo123</code>, <code>bob_demo</code> / <code>password</code>.</p>
      <form method="post" action="/login">
        <label>Username</label><input name="username" required/>
        <label>Password</label><input name="password" type="password" required/>
        <div style="margin-top:16px"><button class="btn" type="submit">Sign In</button></div>
      </form>
    </div>"""
    return _html(body, request, "Sign in")


@app.post("/login")
async def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = _client_ip(request)
    # Controlled SQLi pattern detection on login input
    if SQLI_RE.search(username) or SQLI_RE.search(password):
        queue_telemetry(
            "sql_injection_attempt", ip, "POST", "/login", severity_hint="high", user=username[:64],
            detail={"category": "sql_injection", "owasp": "A03:2021-Injection", "pattern_matched": True},
        )
        if _wants_html(request):
            return _html('<div class="panel"><h1>Sign in failed</h1><div class="notice err">Suspicious login pattern detected and logged by ARMAR.</div><p><a class="btn" href="/login">Try again</a></p></div>', request, "Login rejected", 400)
        return JSONResponse(status_code=400, content={"error": "Suspicious login pattern detected and logged by ARMAR."})

    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT id, username, role FROM lab_users WHERE username = ? AND password = ?", (username, password)).fetchone()
    conn.close()
    if not row:
        FAILED_LOGINS[ip] += 1
        evt_type = "brute_force" if FAILED_LOGINS[ip] >= 5 else "auth_failure"
        queue_telemetry(
            evt_type, ip, "POST", "/login", severity_hint="high" if evt_type == "brute_force" else "medium",
            user=username[:64], detail={"failed_count": FAILED_LOGINS[ip], "category": "broken_auth_bruteforce"},
        )
        if _wants_html(request):
            return _html(
                f'<div class="panel"><h1>Sign in failed</h1><div class="notice err">Invalid username or password (attempt {FAILED_LOGINS[ip]}).</div><p><a class="btn" href="/login">Try again</a></p></div>',
                request, "Invalid login", 401,
            )
        return JSONResponse(status_code=401, content={"error": "Invalid credentials", "attempts": FAILED_LOGINS[ip]})

    FAILED_LOGINS[ip] = 0
    queue_telemetry("normal_login_success", ip, "POST", "/login", severity_hint="low", user=username[:64])
    if _wants_html(request):
        resp = RedirectResponse(url="/account", status_code=303)
        resp.set_cookie("lab_session", f"sess_{row[1]}", httponly=False)
        resp.set_cookie("lab_user", str(row[1]), httponly=False)
        return resp
    resp = JSONResponse({"ok": True, "user": row[1], "role": row[2], "session": f"sess_{row[1]}"})
    resp.set_cookie("lab_session", f"sess_{row[1]}", httponly=False)
    return resp


@app.post("/logout")
def logout(request: Request):
    resp = RedirectResponse(url="/", status_code=303) if _wants_html(request) else JSONResponse({"ok": True})
    resp.delete_cookie("lab_user")
    resp.delete_cookie("lab_session")
    return resp


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    body = """<div class="panel"><h1>Create an account</h1>
      <form method="post" action="/register">
        <label>Username</label><input name="username" required/>
        <label>Email</label><input name="email" type="email" required/>
        <label>Password (weak validation in lab)</label><input name="password" type="password" required/>
        <div style="margin-top:16px"><button class="btn" type="submit">Create Account</button></div>
      </form></div>"""
    return _html(body, request, "Register")


@app.post("/register")
async def register_submit(request: Request, username: str = Form(...), email: str = Form(...), password: str = Form(...)):
    ip = _client_ip(request)
    if len(password) < 6:
        queue_telemetry("weak_credential_policy", ip, "POST", "/register", severity_hint="low", user=username[:64], detail={"category": "broken_auth"})
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("INSERT INTO lab_users (username, password, role, email, notes) VALUES (?, ?, 'customer', ?, 'Registered via demo store')", (username, password, email))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        if _wants_html(request):
            return _html('<div class="panel"><h1>Account exists</h1><div class="notice err">Username already exists.</div><p><a class="btn" href="/register">Try another</a></p></div>', request, "Register", 409)
        return JSONResponse(status_code=409, content={"error": "Username already exists"})
    conn.close()
    if _wants_html(request):
        return RedirectResponse(url="/login", status_code=303)
    return JSONResponse(status_code=201, content={"ok": True, "username": username})


@app.get("/account", response_class=HTMLResponse)
def account_page(request: Request):
    user = _user(request)
    if not user:
        return _html('<div class="panel"><h1>Please sign in</h1><p>Sign in to view your orders.</p><p><a class="btn" href="/login">Sign in</a></p></div>', request, "My account", 200)
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT order_id, items, total, status, created_at FROM store_orders WHERE username = ? ORDER BY order_id DESC",
        (user,),
    ).fetchall()
    conn.close()
    orders_html = "".join(
        f'<tr><td><a href="/orders/{r[0]}">#{r[0]}</a></td><td>{html.escape(str(r[1]))}</td><td>₹{int(r[2]):,}</td><td>{html.escape(str(r[3]))}</td><td>{html.escape(str(r[4])[:10])}</td></tr>'
        for r in rows
    ) or '<tr><td colspan="5">No orders yet. Add something to your cart!</td></tr>'
    body = f"""<div class="wrap"><div class="panel" style="max-width:none">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
        <h1 style="margin:0">My Account — {html.escape(user)}</h1>
        <form method="post" action="/logout"><button class="btn alt sm" type="submit">Sign out</button></form>
      </div>
      <h2 style="font-size:16px;margin:20px 0 0">My Orders</h2>
      <table class="orders"><tr><th>Order</th><th>Items</th><th>Total</th><th>Status</th><th>Date</th></tr>{orders_html}</table>
    </div></div>"""
    return _html(body, request, "My account")


@app.post("/checkout")
async def checkout(request: Request, coupon: str = Form(default="")):
    ip = _client_ip(request)
    user = _user(request)
    if coupon and SQLI_RE.search(coupon):
        queue_telemetry(
            "sql_injection_attempt", ip, "POST", "/checkout", severity_hint="high", user=user,
            detail={"category": "sql_injection", "field": "coupon", "owasp": "A03:2021"},
        )
        return _html('<div class="panel"><h1>Checkout failed</h1><div class="notice err">Suspicious coupon pattern detected and logged by ARMAR.</div><p><a class="btn" href="/cart">Back to cart</a></p></div>', request, "Checkout rejected", 400)
    if coupon and XSS_RE.search(coupon):
        queue_telemetry(
            "xss_attempt", ip, "POST", "/checkout", severity_hint="high", user=user,
            detail={"category": "xss", "field": "coupon", "owasp": "A03:2021"},
        )
    if not user:
        return _html('<div class="panel"><h1>Sign in required</h1><div class="notice warn">Please sign in to place an order.</div><p><a class="btn" href="/login">Sign in</a></p></div>', request, "Checkout", 401)
    cart = CARTS[_cart_key(request)]
    if not cart:
        return RedirectResponse(url="/cart", status_code=303)
    conn = sqlite3.connect(DB_PATH)
    names = []
    total = 0
    for pid, qty in cart.items():
        row = conn.execute("SELECT name, price FROM products WHERE id = ?", (pid,)).fetchone()
        if row:
            names.append(f"{row[0]} x{qty}")
            total += int(row[1]) * int(qty)
    next_id = (conn.execute("SELECT COALESCE(MAX(order_id), 1000) FROM store_orders").fetchone()[0] or 1000) + 1
    conn.execute(
        "INSERT INTO store_orders (order_id, username, items, total, status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (next_id, user, ", ".join(names), total, "Processing", utc_iso()),
    )
    conn.commit()
    conn.close()
    CARTS[_cart_key(request)] = {}
    return RedirectResponse(url="/account", status_code=303)


@app.get("/orders/{order_id}", response_class=HTMLResponse)
async def order_page(order_id: int, request: Request):
    ip = _client_ip(request)
    user = _user(request)
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute(
        "SELECT order_id, username, items, total, status, created_at FROM store_orders WHERE order_id = ?",
        (order_id,),
    ).fetchone()
    conn.close()
    if not row:
        return _html('<div class="panel"><h1>Order not found</h1><p><a class="btn" href="/account">My account</a></p></div>', request, "Order not found", 404)
    # Intentional IDOR sink (LAB ONLY): any visitor can read another synthetic order.
    if user != row[1]:
        queue_telemetry(
            "idor_attempt", ip, "GET", f"/orders/{order_id}", severity_hint="high", user=user,
            detail={"category": "idor", "requested_id": order_id, "owner": row[1], "owasp": "A01:2021"},
        )
    flag = ""
    if user != row[1]:
        flag = '<div class="notice warn">Demo IDOR: you are viewing an order that belongs to another synthetic user. This access was reported to ARMAR.</div>'
    body = f"""<div class="panel">
      <h1>Order #{row[0]}</h1>
      {flag}
      <table class="orders">
        <tr><th>Customer</th><td>{html.escape(str(row[1]))}</td></tr>
        <tr><th>Items</th><td>{html.escape(str(row[2]))}</td></tr>
        <tr><th>Total</th><td>₹{int(row[3]):,}</td></tr>
        <tr><th>Status</th><td>{html.escape(str(row[4]))}</td></tr>
        <tr><th>Placed at</th><td>{html.escape(str(row[5]))}</td></tr>
      </table>
      <p style="margin-top:16px"><a class="btn" href="/account">Back to account</a></p>
    </div>"""
    return _html(body, request, f"Order #{row[0]}")


# --- Additional Lab Endpoints (used by ARMAR Red Team Lab + module checks) ---
@app.get("/contact", response_class=HTMLResponse)
def contact_page(request: Request):
    body = """<div class="panel"><h1>Contact us</h1>
      <form method="post" action="/contact">
        <label>Name</label><input name="name" required/>
        <label>Message</label><textarea name="message" rows="3" required></textarea>
        <div style="margin-top:14px"><button class="btn" type="submit">Send message</button></div>
      </form></div>"""
    return _html(body, request, "Contact")


@app.post("/contact")
async def contact_submit(request: Request, name: str = Form(...), message: str = Form(...)):
    ip = _client_ip(request)
    flagged = bool(XSS_RE.search(message) or XSS_RE.search(name))
    if flagged:
        queue_telemetry("xss_attempt", ip, "POST", "/contact", severity_hint="high", detail={"category": "xss_stored", "owasp": "A03:2021"})
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT INTO contact_messages (name, message, created_at) VALUES (?, ?, ?)", (html.escape(name), html.escape(message), utc_iso()))
    conn.commit()
    conn.close()
    if _wants_html(request):
        return _html('<div class="panel"><h1>Thanks for contacting us</h1><div class="notice ok">Your message was received (synthetic store).</div><p><a class="btn" href="/">Back to store</a></p></div>', request, "Contact")
    return JSONResponse({"ok": True, "flagged_xss_pattern": flagged})


@app.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, id: int = Query(default=1)):
    ip = _client_ip(request)
    if id != 1:
        queue_telemetry("idor_attempt", ip, "GET", f"/profile?id={id}", severity_hint="high", detail={"category": "idor", "requested_id": id, "owasp": "A01:2021"})
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT id, username, role, email, notes FROM lab_users WHERE id = ?", (id,)).fetchone()
    conn.close()
    if not row:
        return _html('<div class="panel"><h1>Customer not found</h1></div>', request, "Customer profile", 404)
    body = (
        f"<div class='panel'><h1>Customer Profile #{row[0]}</h1>"
        f"<p><strong>User:</strong> {html.escape(row[1])}<br/><strong>Role:</strong> {html.escape(row[2])}<br/>"
        f"<strong>Email:</strong> {html.escape(row[3])}<br/><strong>Notes:</strong> {html.escape(row[4])}</p>"
        f"<p><a class='btn' href='/'>Back to store</a></p></div>"
    )
    return _html(body, request, "Customer profile")


@app.get("/api/users/{user_id}")
async def api_get_user(request: Request, user_id: int):
    ip = _client_ip(request)
    if user_id != 1:
        queue_telemetry("idor_attempt", ip, "GET", f"/api/users/{user_id}", severity_hint="high", detail={"category": "idor", "requested_id": user_id, "owasp": "A01:2021"})
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT id, username, role, email, notes FROM lab_users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Synthetic user not found")
    return {"id": row[0], "username": row[1], "role": row[2], "email": row[3], "notes": row[4], "synthetic": True}


@app.get("/api/files")
async def api_virtual_file(request: Request, name: str = Query(default="welcome.txt")):
    """Virtual-only file endpoint (never reads host filesystem)."""
    ip = _client_ip(request)
    if TRAVERSAL_RE.search(name):
        queue_telemetry("path_traversal_attempt", ip, "GET", "/api/files", severity_hint="high", detail={"category": "path_traversal", "requested_name": name[:80], "owasp": "A01:2021"})
        return JSONResponse(status_code=400, content={"error": "Path traversal pattern detected (virtual sandbox only; no host file read)."})
    if name not in VIRTUAL_FILES:
        raise HTTPException(status_code=404, detail="Virtual file not found")
    return {"name": name, "content": VIRTUAL_FILES[name], "sandbox": "in-memory-only"}


@app.get("/api/diagnostic")
async def api_diagnostic(request: Request, cmd: str = Query(default="status")):
    """Non-executing command-injection pattern detector (NEVER executes shell commands)."""
    ip = _client_ip(request)
    if CMDI_RE.search(cmd):
        queue_telemetry("command_injection_attempt", ip, "GET", "/api/diagnostic", severity_hint="critical", detail={"category": "command_injection", "owasp": "A03:2021", "executed": False})
        return JSONResponse(status_code=400, content={"error": "Command-like input detected and logged (non-executing safe sink).", "executed": False})
    return {"status": "ok", "command_checked": cmd[:40], "executed": False, "note": "Safe diagnostic sink only."}


@app.get("/upload", response_class=HTMLResponse)
def upload_page(request: Request):
    body = """<div class="panel"><h1>Bulk product import (demo)</h1>
      <p style="color:#4b5563">Files are inspected in memory only and never written to disk or executed.</p>
      <form method="post" action="/upload" enctype="multipart/form-data">
        <input type="file" name="file" required/>
        <div style="margin-top:14px"><button class="btn" type="submit">Upload for Inspection</button></div>
      </form></div>"""
    return _html(body, request, "Bulk import")


@app.post("/upload")
async def upload_file(request: Request, file: UploadFile):
    ip = _client_ip(request)
    filename = Path(file.filename or "unnamed.txt").name
    ext = Path(filename).suffix.lower()
    raw = await file.read(65536)
    flagged = ext in SUSPICIOUS_EXTS
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT INTO upload_logs (filename, size_bytes, extension, flagged, created_at) VALUES (?, ?, ?, ?, ?)", (filename, len(raw), ext, int(flagged), utc_iso()))
    conn.commit()
    conn.close()
    if flagged:
        queue_telemetry("insecure_upload", ip, "POST", "/upload", severity_hint="high", detail={"category": "insecure_file_upload", "filename": filename, "extension": ext, "owasp": "A04:2021", "stored_on_disk": False})
    return {"ok": True, "filename": filename, "extension": ext, "size_bytes": len(raw), "flagged": flagged, "stored_on_disk": False}


@app.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    ip = _client_ip(request)
    queue_telemetry("security_misconfiguration_probe", ip, "GET", "/admin", severity_hint="medium", detail={"category": "broken_access_control_admin", "owasp": "A05:2021"})
    body = """<div class="panel"><h1>Store Admin (exposed demo view)</h1>
      <div class="notice warn">This admin view is intentionally unprotected in the demo store.</div>
      <p>Environment: <code>LAB_DEBUG=true</code> · Synthetic DB: <code>lab.db</code> · Outbound access: <code>disabled</code></p>
      <p><a class="btn alt" href="/">Back to store</a></p></div>"""
    return _html(body, request, "Store Admin")


@app.get("/api/misconfig-check")
async def misconfig_check(request: Request):
    ip = _client_ip(request)
    queue_telemetry("security_misconfiguration_probe", ip, "GET", "/api/misconfig-check", severity_hint="medium", detail={"category": "security_misconfiguration", "owasp": "A05:2021"})
    return {"debug_enabled": True, "directory_listing_banner": True, "synthetic_env": "lab-only", "weak_headers": True}


@app.get("/api/rate-test")
async def rate_test(request: Request):
    return {"ok": True, "source_ip": _client_ip(request), "requests_in_window": len(REQUEST_WINDOWS[_client_ip(request)])}


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(full_path: str, request: Request):
    path = "/" + full_path
    ip = _client_ip(request)
    is_probe = path in PROBE_PATHS or any(
        key in path.lower() for key in ("wp-admin", "wp-login", ".env", "phpmyadmin", "backup", ".git", "config.php", "sql")
    )
    if is_probe:
        queue_telemetry(
            "directory_probe", ip, request.method, path, severity_hint="medium",
            detail={"category": "directory_probe", "target_path": path[:120], "owasp": "A05:2021"},
        )
    if _wants_html(request):
        return _html('<div class="panel"><h1>Page not found</h1><p>The page you requested does not exist on this store.</p><p><a class="btn" href="/">Back to store</a></p></div>', request, "Not found", 404)
    return JSONResponse(status_code=404, content={"detail": "Not Found", "synthetic_lab": True})
