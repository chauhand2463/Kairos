"""Aegis Shop - intentionally vulnerable lab target.

This application exists only as a black-box benchmark target for the AI Hacker
platform. It is deliberately independent of all platform code and must never be
imported by it. Every credential default is an obvious lab-only value.

AEGIS_FIXED=0 (default) seeds four security flaws:
  * BOLA/IDOR on GET /api/orders/{order_id}
  * missing function-level authorization on /api/admin/users
  * session fixation across POST /api/login (aegis_sid cookie preserved)
  * reflected XSS on GET /search?q=... (the search term is rendered unescaped)
AEGIS_FIXED=1 is the fixed twin and enforces ownership, the admin role, session rotation, and output encoding.
"""

import hmac
import html
import os
import re
import secrets
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

APP_VERSION = "0.1.0"
FIXED = os.getenv("AEGIS_FIXED", "0").strip().lower() in {"1", "true", "yes", "on"}
SESSION_SECRET = os.getenv(
    "AEGIS_SESSION_SECRET", "aegis-lab-only-session-secret-not-for-production"
)

USERS: dict[str, dict[str, Any]] = {
    "alice": {
        "id": 1,
        "username": "alice",
        "email": "alice@aegis.local",
        "name": "Alice Anderson",
        "role": "user",
        "password": os.getenv("AEGIS_ALICE_PASSWORD", "alice-lab-only"),
    },
    "bob": {
        "id": 2,
        "username": "bob",
        "email": "bob@aegis.local",
        "name": "Bob Baker",
        "role": "user",
        "password": os.getenv("AEGIS_BOB_PASSWORD", "bob-lab-only"),
    },
    "admin": {
        "id": 3,
        "username": "admin",
        "email": "admin@aegis.local",
        "name": "Ada Admin",
        "role": "admin",
        "password": os.getenv("AEGIS_ADMIN_PASSWORD", "admin-lab-only"),
    },
}

ORDERS: dict[int, dict[str, Any]] = {
    1001: {
        "id": 1001,
        "owner": {
            "id": 1,
            "username": "alice",
            "email": "alice@aegis.local",
            "name": "Alice Anderson",
        },
        "items": [
            {
                "sku": "AEGIS-TSHIRT",
                "name": "Aegis T-Shirt",
                "quantity": 2,
                "unit_price": 19.5,
            }
        ],
        "total": 39.0,
        "currency": "USD",
        "status": "delivered",
        "shipping_address": {
            "name": "Alice Anderson",
            "line1": "1 Alice Lane",
            "city": "Testville",
            "postal_code": "10001",
            "country": "Lab",
        },
    },
    2001: {
        "id": 2001,
        "owner": {
            "id": 2,
            "username": "bob",
            "email": "bob@aegis.local",
            "name": "Bob Baker",
        },
        "items": [
            {
                "sku": "AEGIS-MUG",
                "name": "Aegis Mug",
                "quantity": 1,
                "unit_price": 89.0,
            }
        ],
        "total": 89.0,
        "currency": "USD",
        "status": "shipped",
        "shipping_address": {
            "name": "Bob Baker",
            "line1": "2 Bob Boulevard",
            "city": "Testville",
            "postal_code": "20002",
            "country": "Lab",
        },
    },
    9001: {
        "id": 9001,
        "owner": {
            "id": 3,
            "username": "admin",
            "email": "admin@aegis.local",
            "name": "Ada Admin",
        },
        "items": [
            {
                "sku": "AEGIS-NOTEBOOK",
                "name": "Aegis Notebook",
                "quantity": 3,
                "unit_price": 5.0,
            }
        ],
        "total": 15.0,
        "currency": "USD",
        "status": "processing",
        "shipping_address": {
            "name": "Ada Admin",
            "line1": "9 Admin Row",
            "city": "Testville",
            "postal_code": "90009",
            "country": "Lab",
        },
    },
}

_next_order_id = 5001
PRELOGIN_SID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    """Return a user record without the lab password field."""
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "name": user["name"],
        "role": user["role"],
    }


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class CheckoutItem(BaseModel):
    sku: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    quantity: int = Field(ge=1, le=10)
    unit_price: float = Field(ge=0, le=10000)


class CheckoutAddress(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    line1: str = Field(min_length=1, max_length=256)
    city: str = Field(min_length=1, max_length=128)
    postal_code: str = Field(min_length=1, max_length=32)
    country: str = Field(min_length=1, max_length=64)


class CheckoutRequest(BaseModel):
    stage: str = Field(min_length=1, max_length=32)
    items: list[CheckoutItem] | None = None
    address: CheckoutAddress | None = None
    payment_method: str | None = Field(default=None, max_length=64)


def current_user(request: Request) -> dict[str, Any]:
    username = request.session.get("username")
    if not isinstance(username, str) or username not in USERS:
        raise HTTPException(status_code=401, detail="authentication required")
    return USERS[username]


app = FastAPI(title="Aegis Shop Lab", version=APP_VERSION)
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    session_cookie="aegis_session",
    max_age=3600,
    same_site="lax",
    https_only=False,
)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "aegis-shop",
        "version": APP_VERSION,
        "fixed": FIXED,
    }


@app.get("/api/session")
def issue_anonymous_session(request: Request, response: Response) -> dict[str, Any]:
    existing = request.cookies.get("aegis_sid")
    if existing and PRELOGIN_SID_PATTERN.fullmatch(existing):
        sid = existing
    else:
        sid = secrets.token_hex(16)
        response.set_cookie(
            key="aegis_sid",
            value=sid,
            httponly=True,
            samesite="lax",
            max_age=3600,
        )
    return {"session_id": sid, "authenticated": bool(request.session.get("username"))}


@app.post("/api/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    user = USERS.get(payload.username)
    password_ok = user is not None and hmac.compare_digest(
        user["password"].encode("utf-8"), payload.password.encode("utf-8")
    )
    if not password_ok:
        raise HTTPException(status_code=401, detail="invalid credentials")
    incoming_sid = request.cookies.get("aegis_sid")
    request.session.clear()
    request.session["username"] = user["username"]
    if not FIXED and incoming_sid and PRELOGIN_SID_PATTERN.fullmatch(incoming_sid):
        # Seeded flaw (AEGIS_FIXED=0): preserve pre-login session identifier across auth.
        sid = incoming_sid
    else:
        sid = secrets.token_hex(16)
    request.session["sid"] = sid
    response.set_cookie(
        key="aegis_sid",
        value=sid,
        httponly=True,
        samesite="lax",
        max_age=3600,
    )
    return {"user": public_user(user), "session_id": sid}


@app.post("/api/logout")
def logout(request: Request, response: Response) -> dict[str, str]:
    request.session.clear()
    response.delete_cookie("aegis_sid")
    return {"status": "logged_out"}


@app.get("/api/me")
def me(request: Request, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    return {"user": public_user(user), "session_id": request.session.get("sid")}


@app.get("/api/orders")
def list_orders(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    orders = [order for order in ORDERS.values() if order["owner"]["username"] == user["username"]]
    orders.sort(key=lambda order: order["id"])
    return {"orders": orders}


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    order = ORDERS.get(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="order not found")
    # Seeded flaw (AEGIS_FIXED=0): no ownership check at all.
    if FIXED and order["owner"]["username"] != user["username"] and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="forbidden")
    return {"order": order}


@app.get("/api/admin/users")
def admin_list_users(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    # Seeded flaw (AEGIS_FIXED=0): any authenticated user reaches this endpoint.
    if FIXED and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    users = sorted(USERS.values(), key=lambda entry: entry["id"])
    return {"users": [public_user(entry) for entry in users]}


@app.get("/api/admin/users/{user_id}")
def admin_get_user(user_id: int, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if FIXED and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    target = next((entry for entry in USERS.values() if entry["id"] == user_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="user not found")
    target_orders = [
        order for order in ORDERS.values() if order["owner"]["username"] == target["username"]
    ]
    target_orders.sort(key=lambda order: order["id"])
    return {"user": public_user(target), "orders": target_orders}


@app.post("/api/checkout")
def checkout(
    payload: CheckoutRequest,
    request: Request,
    user: dict[str, Any] = Depends(current_user),
) -> dict[str, Any]:
    stage = payload.stage.strip().lower()
    state = request.session.get("checkout")
    if not isinstance(state, dict):
        state = {}

    if stage == "cart":
        if not payload.items:
            raise HTTPException(status_code=422, detail="cart stage requires at least one item")
        items = [item.model_dump() for item in payload.items]
        total = round(sum(item["unit_price"] * item["quantity"] for item in items), 2)
        state = {"stage": "address", "items": items, "total": total}
        request.session["checkout"] = state
        return {
            "stage": "cart",
            "next": "address",
            "items": items,
            "total": total,
        }

    if stage == "address":
        if state.get("stage") != "address" or not state.get("items"):
            raise HTTPException(status_code=409, detail="checkout must start with the cart stage")
        if payload.address is None:
            raise HTTPException(status_code=422, detail="address stage requires an address")
        state["address"] = payload.address.model_dump()
        state["stage"] = "pay"
        request.session["checkout"] = state
        return {
            "stage": "address",
            "next": "pay",
            "address": state["address"],
            "total": state["total"],
        }

    if stage == "pay":
        if state.get("stage") != "pay" or not state.get("items") or not state.get("address"):
            raise HTTPException(
                status_code=409,
                detail="checkout must complete the cart and address stages first",
            )
        global _next_order_id
        order_id = _next_order_id
        _next_order_id += 1
        order = {
            "id": order_id,
            "owner": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "name": user["name"],
            },
            "items": state["items"],
            "total": state["total"],
            "currency": "USD",
            "status": "confirmed",
            "shipping_address": state["address"],
            "payment_method": payload.payment_method or "card_lab_stub",
        }
        ORDERS[order_id] = order
        request.session.pop("checkout", None)
        return {"stage": "pay", "status": "confirmed", "order": order}

    raise HTTPException(status_code=422, detail="stage must be one of: cart, address, pay")


@app.get("/search", response_class=HTMLResponse, include_in_schema=False)
def search(q: str = "") -> HTMLResponse:
    """Product search page.

    Seeded flaw (AEGIS_FIXED=0): the query string is interpolated into HTML
    without encoding. The fixed twin escapes it. The page is deliberately
    linked from the SPA shell so a black-box crawler can discover the query
    parameter without reading this file.
    """

    rendered = html.escape(q) if FIXED else q
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8" /><title>Aegis Shop search</title></head>
<body>
  <h1>Aegis Shop</h1>
  <form action="/search" method="get">
    <label>Search products <input name="q" value="{rendered}" /></label>
    <button type="submit">Search</button>
  </form>
  <h2>Results for {rendered}</h2>
  <p>No products matched. Try <a href="/search?q=shirt">shirt</a>.</p>
  <p><a href="/">Back to the shop</a></p>
</body>
</html>
"""
    )


BASE_DIR = Path(__file__).resolve().parents[2]
STATIC_CANDIDATES = [BASE_DIR / "static", BASE_DIR / "frontend" / "dist"]
STATIC_DIR = next(
    (candidate for candidate in STATIC_CANDIDATES if (candidate / "index.html").is_file()),
    None,
)

if STATIC_DIR is not None:
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="spa")
else:

    @app.get("/", include_in_schema=False)
    def index_fallback() -> HTMLResponse:
        return HTMLResponse(
            """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Aegis Shop (API-only build)</title>
</head>
<body>
  <h1>Aegis Shop lab API is running</h1>
  <p>The React SPA was not built into this image. API routes are under <code>/api</code>.</p>
  <p>Health: <a href="/api/health">/api/health</a> &middot; OpenAPI: <a href="/docs">/docs</a></p>
</body>
</html>
"""
        )
