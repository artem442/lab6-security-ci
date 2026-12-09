"""Контрольований навчальний REST API інтернет-магазину для лабораторної роботи № 6.

Моделює автентифікацію Bearer-токенами, рольове й об'єктне розмежування доступу
(RBAC та захист від IDOR), фільтрацію чутливих полів, обмеження частоти запитів,
ідемпотентне створення замовлень і контрольовані мережеві збої (тайм-аути, 503).
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


INITIAL_PRODUCTS: list[dict[str, Any]] = [
    {
        "id": 1,
        "name": "Механічна клавіатура Keychron K2",
        "category": "peripherals",
        "price": 3499.00,
        "stock": 12,
        "currency": "UAH",
    },
    {
        "id": 2,
        "name": "Бездротова миша Logitech MX Master 3S",
        "category": "peripherals",
        "price": 4199.50,
        "stock": 8,
        "currency": "UAH",
    },
    {
        "id": 3,
        "name": "Апаратний ключ безпеки YubiKey 5C NFC",
        "category": "security",
        "price": 2650.00,
        "stock": 5,
        "currency": "UAH",
    },
    {
        "id": 4,
        "name": "SSD-накопичувач Samsung 990 PRO 1TB",
        "category": "storage",
        "price": 4899.00,
        "stock": 15,
        "currency": "UAH",
    },
]

# Навчальні облікові дані тестового стенду (лише для локального / CI-тестування).
TEST_USERS_SEED: list[dict[str, Any]] = [
    {
        "id": 1,
        "username": "user_a",
        "test_passphrase": "demo-user-a-pass",
        "full_name": "Олена Коваль",
        "email": "user_a@store.test",
        "role": "customer",
        "internal_notes": "vip_segment_internal_flag",
    },
    {
        "id": 2,
        "username": "user_b",
        "test_passphrase": "demo-user-b-pass",
        "full_name": "Дмитро Бондар",
        "email": "user_b@store.test",
        "role": "customer",
        "internal_notes": "standard_segment_internal_flag",
    },
    {
        "id": 3,
        "username": "admin",
        "test_passphrase": "demo-admin-pass",
        "full_name": "Адміністратор магазину",
        "email": "admin@store.test",
        "role": "admin",
        "internal_notes": "privileged_operator_internal_flag",
    },
]

INITIAL_ORDERS: dict[int, dict[str, Any]] = {
    1001: {
        "id": 1001,
        "owner_id": 1,
        "owner_username": "user_a",
        "items": [
            {
                "product_id": 3,
                "name": "Апаратний ключ безпеки YubiKey 5C NFC",
                "quantity": 1,
                "unit_price": 2650.00,
                "line_total": 2650.00,
            }
        ],
        "total": 2650.00,
        "currency": "UAH",
        "delivery_address": "м. Дніпро, відділення № 12",
        "status": "confirmed",
        "internal_audit_flag": "risk_score=0.02",
    },
    1002: {
        "id": 1002,
        "owner_id": 2,
        "owner_username": "user_b",
        "items": [
            {
                "product_id": 1,
                "name": "Механічна клавіатура Keychron K2",
                "quantity": 1,
                "unit_price": 3499.00,
                "line_total": 3499.00,
            }
        ],
        "total": 3499.00,
        "currency": "UAH",
        "delivery_address": "м. Київ, відділення № 45",
        "status": "confirmed",
        "internal_audit_flag": "risk_score=0.05",
    },
}

MAX_LOGIN_FAILURES = 5
RATE_LIMIT_WINDOW_SEC = 60
REQUEST_MAX_AGE_SEC = 300


class APIError(Exception):
    """Структурована помилка API без витоку внутрішніх деталей реалізації."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers or {}

    def to_payload(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
            }
        }


def _hash_passphrase(passphrase: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt.encode("utf-8"),
        10_000,
    )
    return f"pbkdf2_sha256${salt}${digest.hex()}"


def _verify_passphrase(passphrase: str, stored_hash: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt, _ = parts
    candidate = _hash_passphrase(passphrase, salt)
    return hmac.compare_digest(candidate, stored_hash)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class StoreState:
    """Потокобезпечний стан навчального інтернет-магазину."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._signing_key = secrets.token_bytes(32)
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.products: dict[int, dict[str, Any]] = {
                p["id"]: copy.deepcopy(p) for p in INITIAL_PRODUCTS
            }
            self.users_by_username: dict[str, dict[str, Any]] = {}
            self.users_by_id: dict[int, dict[str, Any]] = {}
            for seed in TEST_USERS_SEED:
                salt = secrets.token_hex(8)
                record = {
                    "id": seed["id"],
                    "username": seed["username"],
                    "full_name": seed["full_name"],
                    "email": seed["email"],
                    "role": seed["role"],
                    "password_hash": _hash_passphrase(seed["test_passphrase"], salt),
                    "api_secret": f"internal-only-{secrets.token_hex(12)}",
                    "internal_notes": seed["internal_notes"],
                }
                self.users_by_username[record["username"]] = record
                self.users_by_id[record["id"]] = record

            self.orders: dict[int, dict[str, Any]] = copy.deepcopy(INITIAL_ORDERS)
            self.next_order_id = 1003
            self.idempotency_store: dict[tuple[int, str], dict[str, Any]] = {}
            self.failed_logins: dict[str, list[float]] = {}
            self.flaky_counters: dict[str, int] = {}

    def issue_token(self, user: dict[str, Any], ttl_seconds: int = 3600) -> str:
        now = int(time.time())
        payload = {
            "sub": user["id"],
            "username": user["username"],
            "role": user["role"],
            "iat": now,
            "exp": now + ttl_seconds,
        }
        payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        encoded_payload = _b64url_encode(payload_bytes)
        sig = hmac.new(
            self._signing_key,
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return f"{encoded_payload}.{_b64url_encode(sig)}"

    def verify_token(self, token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "INVALID_TOKEN",
                "Некоректний або пошкоджений токен доступу",
            )
        encoded_payload, encoded_sig = parts
        expected_sig = hmac.new(
            self._signing_key,
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        try:
            actual_sig = _b64url_decode(encoded_sig)
        except Exception as exc:
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "INVALID_TOKEN",
                "Некоректний підпис токена",
            ) from exc

        if not hmac.compare_digest(actual_sig, expected_sig):
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "INVALID_TOKEN",
                "Підпис токена не пройшов перевірку",
            )

        try:
            payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
        except Exception as exc:
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "INVALID_TOKEN",
                "Не вдалося розібрати корисне навантаження токена",
            ) from exc

        if payload.get("exp", 0) < int(time.time()):
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "TOKEN_EXPIRED",
                "Термін дії токена завершився",
            )

        with self._lock:
            user = self.users_by_id.get(payload.get("sub"))
            if user is None:
                raise APIError(
                    HTTPStatus.UNAUTHORIZED,
                    "INVALID_TOKEN",
                    "Обліковий запис токена не знайдено",
                )
            return copy.deepcopy(user)

    @staticmethod
    def serialize_profile(user: dict[str, Any]) -> dict[str, Any]:
        """Повертає лише безпечні публічні поля профілю (whitelist)."""
        return {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"],
        }

    @staticmethod
    def serialize_order(order: dict[str, Any]) -> dict[str, Any]:
        """Повертає лише публічні поля замовлення без службових прапорців."""
        return {
            "id": order["id"],
            "owner_id": order["owner_id"],
            "owner_username": order["owner_username"],
            "items": copy.deepcopy(order["items"]),
            "total": order["total"],
            "currency": order["currency"],
            "delivery_address": order["delivery_address"],
            "status": order["status"],
        }

    def login(self, username: str, password: str, ttl_seconds: int = 3600) -> dict[str, Any]:
        if not isinstance(username, str) or not isinstance(password, str) or not username:
            raise APIError(
                HTTPStatus.BAD_REQUEST,
                "INVALID_CREDENTIALS_PAYLOAD",
                "Поля username та password є обов'язковими рядками",
            )

        now = time.time()
        with self._lock:
            attempts = [
                ts
                for ts in self.failed_logins.get(username, [])
                if now - ts < RATE_LIMIT_WINDOW_SEC
            ]
            self.failed_logins[username] = attempts
            if len(attempts) >= MAX_LOGIN_FAILURES:
                raise APIError(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "Забагато невдалих спроб входу. Спробуйте пізніше",
                    headers={"Retry-After": str(RATE_LIMIT_WINDOW_SEC)},
                )

            user = self.users_by_username.get(username)
            if user is None or not _verify_passphrase(password, user["password_hash"]):
                attempts.append(now)
                self.failed_logins[username] = attempts
                raise APIError(
                    HTTPStatus.UNAUTHORIZED,
                    "INVALID_CREDENTIALS",
                    "Невірний логін або пароль",
                )

            self.failed_logins[username] = []
            if not _is_strict_int(ttl_seconds):
                raise APIError(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_TTL",
                    "ttl_seconds має бути цілим числом",
                )
            token = self.issue_token(user, ttl_seconds=ttl_seconds)
            return {
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": ttl_seconds,
                "user": self.serialize_profile(user),
            }

    def list_products(self) -> list[dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(p) for p in self.products.values()]

    def list_orders_for_user(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        with self._lock:
            return [
                self.serialize_order(o)
                for o in self.orders.values()
                if o["owner_id"] == user["id"]
            ]

    def list_all_orders_admin(self, user: dict[str, Any]) -> list[dict[str, Any]]:
        if user["role"] != "admin":
            raise APIError(
                HTTPStatus.FORBIDDEN,
                "INSUFFICIENT_PERMISSIONS",
                "Доступ дозволено лише адміністраторам",
            )
        with self._lock:
            return [self.serialize_order(o) for o in self.orders.values()]

    def get_order(self, user: dict[str, Any], order_id: int) -> dict[str, Any]:
        with self._lock:
            order = self.orders.get(order_id)
            if order is None:
                raise APIError(
                    HTTPStatus.NOT_FOUND,
                    "ORDER_NOT_FOUND",
                    "Замовлення не знайдено",
                )
            if order["owner_id"] != user["id"] and user["role"] != "admin":
                raise APIError(
                    HTTPStatus.FORBIDDEN,
                    "ACCESS_DENIED",
                    "Недостатньо прав для перегляду цього замовлення",
                )
            return self.serialize_order(order)

    def update_order(
        self,
        user: dict[str, Any],
        order_id: int,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        with self._lock:
            order = self.orders.get(order_id)
            if order is None:
                raise APIError(
                    HTTPStatus.NOT_FOUND,
                    "ORDER_NOT_FOUND",
                    "Замовлення не знайдено",
                )
            if order["owner_id"] != user["id"] and user["role"] != "admin":
                raise APIError(
                    HTTPStatus.FORBIDDEN,
                    "ACCESS_DENIED",
                    "Заборонено змінювати чуже замовлення",
                )
            allowed_statuses = {"confirmed", "cancelled"}
            if "delivery_address" in payload:
                address = payload["delivery_address"]
                if not isinstance(address, str) or not address.strip():
                    raise APIError(
                        HTTPStatus.BAD_REQUEST,
                        "INVALID_ADDRESS",
                        "Адреса доставки має бути непорожнім рядком",
                    )
                order["delivery_address"] = address.strip()
            if "status" in payload:
                status = payload["status"]
                if status not in allowed_statuses:
                    raise APIError(
                        HTTPStatus.BAD_REQUEST,
                        "INVALID_STATUS",
                        "Недопустимий статус замовлення",
                    )
                order["status"] = status
            return self.serialize_order(order)

    def create_order(
        self,
        user: dict[str, Any],
        payload: dict[str, Any],
        idempotency_key: str | None = None,
        simulate_failures: int = 0,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        canonical_payload = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        payload_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

        with self._lock:
            # Симуляція тимчасових мережевих/серверних збоїв перед фіксацією операції.
            if simulate_failures > 0 and idempotency_key:
                fail_key = f"order:{user['id']}:{idempotency_key}"
                seen = self.flaky_counters.get(fail_key, 0) + 1
                self.flaky_counters[fail_key] = seen
                if seen <= simulate_failures:
                    raise APIError(
                        HTTPStatus.SERVICE_UNAVAILABLE,
                        "TEMPORARY_UNAVAILABLE",
                        "Сервіс оформлення замовлень тимчасово перевантажений",
                        headers={"Retry-After": "0.05"},
                    )

            if idempotency_key:
                cache_key = (user["id"], idempotency_key)
                existing = self.idempotency_store.get(cache_key)
                if existing is not None:
                    if existing["payload_hash"] != payload_hash:
                        raise APIError(
                            HTTPStatus.CONFLICT,
                            "IDEMPOTENCY_CONFLICT",
                            "Ключ ідемпотентності вже використано з іншими параметрами запиту",
                        )
                    return (
                        HTTPStatus.OK,
                        copy.deepcopy(existing["response"]),
                        {"X-Idempotent-Replay": "true"},
                    )

            items_raw = payload.get("items")
            delivery_address = payload.get("delivery_address", "")
            if not isinstance(items_raw, list) or not items_raw:
                raise APIError(
                    HTTPStatus.BAD_REQUEST,
                    "EMPTY_ITEMS",
                    "Список товарів не може бути порожнім",
                )
            if not isinstance(delivery_address, str) or not delivery_address.strip():
                raise APIError(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_ADDRESS",
                    "Потрібно вказати коректну адресу доставки",
                )

            resolved_items: list[dict[str, Any]] = []
            stock_deductions: dict[int, int] = {}
            total = 0.0
            for entry in items_raw:
                if not isinstance(entry, dict):
                    raise APIError(
                        HTTPStatus.BAD_REQUEST,
                        "INVALID_ITEM",
                        "Кожна позиція замовлення має бути об'єктом",
                    )
                product_id = entry.get("product_id")
                quantity = entry.get("quantity")
                if not _is_strict_int(product_id) or not _is_strict_int(quantity) or quantity <= 0:
                    raise APIError(
                        HTTPStatus.BAD_REQUEST,
                        "INVALID_QUANTITY",
                        "product_id та quantity мають бути додатними цілими числами",
                    )
                product = self.products.get(product_id)
                if product is None:
                    raise APIError(
                        HTTPStatus.NOT_FOUND,
                        "PRODUCT_NOT_FOUND",
                        "Товар не знайдено",
                    )
                needed = stock_deductions.get(product_id, 0) + quantity
                if needed > product["stock"]:
                    raise APIError(
                        HTTPStatus.CONFLICT,
                        "INSUFFICIENT_STOCK",
                        "Недостатньо товару на складі",
                    )
                stock_deductions[product_id] = needed
                line_total = round(product["price"] * quantity, 2)
                total = round(total + line_total, 2)
                resolved_items.append(
                    {
                        "product_id": product_id,
                        "name": product["name"],
                        "quantity": quantity,
                        "unit_price": product["price"],
                        "line_total": line_total,
                    }
                )

            for product_id, qty in stock_deductions.items():
                self.products[product_id]["stock"] -= qty

            order_id = self.next_order_id
            self.next_order_id += 1
            order = {
                "id": order_id,
                "owner_id": user["id"],
                "owner_username": user["username"],
                "items": resolved_items,
                "total": total,
                "currency": "UAH",
                "delivery_address": delivery_address.strip(),
                "status": "confirmed",
                "internal_audit_flag": "risk_score=0.01",
            }
            self.orders[order_id] = order
            serialized = self.serialize_order(order)

            if idempotency_key:
                self.idempotency_store[(user["id"], idempotency_key)] = {
                    "payload_hash": payload_hash,
                    "response": copy.deepcopy(serialized),
                }

            return HTTPStatus.CREATED, serialized, {"X-Idempotent-Replay": "false"}

    def handle_flaky(self, key: str, fail_times: int) -> dict[str, Any]:
        with self._lock:
            attempt = self.flaky_counters.get(key, 0) + 1
            self.flaky_counters[key] = attempt
        if attempt <= fail_times:
            raise APIError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                f"Тимчасова недоступність сервісу (спроба {attempt} із {fail_times})",
                headers={"Retry-After": "0.05"},
            )
        return {
            "status": "recovered",
            "key": key,
            "attempt": attempt,
        }


class StoreHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        state: StoreState,
        quiet: bool = False,
    ) -> None:
        self.state = state
        self.quiet = quiet
        super().__init__(server_address, StoreRequestHandler)


class StoreRequestHandler(BaseHTTPRequestHandler):
    server: StoreHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        if not self.server.quiet:
            super().log_message(format, *args)

    def _send_json(
        self,
        status_code: int,
        payload: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(int(status_code))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            # Клієнт міг закрити з'єднання через тайм-аут — це очікувана поведінка.
            pass

    def _read_json_body(self) -> dict[str, Any]:
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError as exc:
            raise APIError(
                HTTPStatus.BAD_REQUEST,
                "INVALID_CONTENT_LENGTH",
                "Некоректний заголовок Content-Length",
            ) from exc
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise APIError(
                HTTPStatus.BAD_REQUEST,
                "INVALID_JSON",
                "Тіло запиту не є коректним JSON",
            ) from exc
        if not isinstance(parsed, dict):
            raise APIError(
                HTTPStatus.BAD_REQUEST,
                "INVALID_JSON_OBJECT",
                "Очікується JSON-об'єкт",
            )
        return parsed

    def _require_auth(self) -> dict[str, Any]:
        auth_header = self.headers.get("Authorization")
        if not auth_header:
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "MISSING_TOKEN",
                "Потрібен заголовок Authorization із Bearer-токеном",
            )
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0] != "Bearer" or not parts[1].strip():
            raise APIError(
                HTTPStatus.UNAUTHORIZED,
                "INVALID_AUTH_HEADER",
                "Заголовок Authorization має бути у форматі Bearer <token>",
            )
        return self.server.state.verify_token(parts[1].strip())

    def _check_request_freshness(self) -> None:
        ts_header = self.headers.get("X-Request-Timestamp")
        if ts_header is None:
            return
        try:
            req_ts = int(ts_header)
        except ValueError as exc:
            raise APIError(
                HTTPStatus.BAD_REQUEST,
                "INVALID_TIMESTAMP",
                "Заголовок X-Request-Timestamp має містити цілий Unix timestamp",
            ) from exc
        if abs(int(time.time()) - req_ts) > REQUEST_MAX_AGE_SEC:
            raise APIError(
                HTTPStatus.BAD_REQUEST,
                "REQUEST_EXPIRED",
                "Термін актуальності запиту вичерпано",
            )

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        state = self.server.state

        if method == "GET" and path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "store-security-api"})
            return

        if method == "POST" and path == "/api/reset":
            state.reset()
            self._send_json(HTTPStatus.OK, {"status": "reset"})
            return

        if method == "POST" and path == "/api/auth/login":
            body = self._read_json_body()
            result = state.login(
                username=body.get("username", ""),
                password=body.get("password", ""),
                ttl_seconds=body.get("ttl_seconds", 3600),
            )
            self._send_json(HTTPStatus.OK, result)
            return

        if method == "GET" and path == "/api/products":
            self._send_json(HTTPStatus.OK, {"products": state.list_products()})
            return

        if method == "GET" and path == "/api/profile":
            user = self._require_auth()
            self._send_json(HTTPStatus.OK, state.serialize_profile(user))
            return

        if method == "GET" and path == "/api/admin/orders":
            user = self._require_auth()
            orders = state.list_all_orders_admin(user)
            self._send_json(HTTPStatus.OK, {"orders": orders})
            return

        if method == "GET" and path == "/api/orders":
            user = self._require_auth()
            self._send_json(HTTPStatus.OK, {"orders": state.list_orders_for_user(user)})
            return

        if method == "POST" and path == "/api/orders":
            self._check_request_freshness()
            user = self._require_auth()
            body = self._read_json_body()
            idempotency_key = self.headers.get("Idempotency-Key")
            sim_header = self.headers.get("X-Simulate-Transient-Failures", "0")
            try:
                sim_failures = max(0, min(5, int(sim_header)))
            except ValueError:
                sim_failures = 0
            status_code, order_data, extra_headers = state.create_order(
                user=user,
                payload=body,
                idempotency_key=idempotency_key,
                simulate_failures=sim_failures,
            )
            self._send_json(status_code, order_data, extra_headers=extra_headers)
            return

        if path.startswith("/api/orders/"):
            user = self._require_auth()
            raw_id = path.removeprefix("/api/orders/")
            try:
                order_id = int(raw_id)
            except ValueError as exc:
                raise APIError(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_ORDER_ID",
                    "Ідентифікатор замовлення має бути цілим числом",
                ) from exc
            if method == "GET":
                self._send_json(HTTPStatus.OK, state.get_order(user, order_id))
                return
            if method == "PATCH":
                body = self._read_json_body()
                self._send_json(HTTPStatus.OK, state.update_order(user, order_id, body))
                return

        if method == "GET" and path == "/api/test/delay":
            raw_sec = query.get("seconds", ["1.0"])[0]
            try:
                delay = max(0.0, min(5.0, float(raw_sec)))
            except ValueError as exc:
                raise APIError(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_DELAY",
                    "Параметр seconds має бути числом",
                ) from exc
            time.sleep(delay)
            self._send_json(HTTPStatus.OK, {"status": "completed", "delayed_seconds": delay})
            return

        if method == "GET" and path == "/api/test/flaky":
            key = query.get("key", ["default"])[0]
            raw_fail = query.get("fail_times", ["2"])[0]
            try:
                fail_times = max(0, min(10, int(raw_fail)))
            except ValueError as exc:
                raise APIError(
                    HTTPStatus.BAD_REQUEST,
                    "INVALID_FAIL_TIMES",
                    "Параметр fail_times має бути цілим числом",
                ) from exc
            self._send_json(HTTPStatus.OK, state.handle_flaky(key, fail_times))
            return

        raise APIError(
            HTTPStatus.NOT_FOUND,
            "ENDPOINT_NOT_FOUND",
            "Запитаний ресурс не існує",
        )

    def _safe_handle(self, method: str) -> None:
        try:
            self._dispatch(method)
        except APIError as err:
            self._send_json(err.status_code, err.to_payload(), extra_headers=err.headers)
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": {"code": "INTERNAL_ERROR", "message": "Внутрішня помилка сервера"}},
            )

    def do_GET(self) -> None:
        self._safe_handle("GET")

    def do_POST(self) -> None:
        self._safe_handle("POST")

    def do_PATCH(self) -> None:
        self._safe_handle("PATCH")


def start_server_in_thread(
    host: str = "127.0.0.1",
    port: int = 0,
    quiet: bool = True,
) -> tuple[StoreHTTPServer, str]:
    state = StoreState()
    server = StoreHTTPServer((host, port), state=state, quiet=quiet)
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://{host}:{actual_port}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Навчальний Store Security API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    state = StoreState()
    server = StoreHTTPServer((args.host, args.port), state=state, quiet=args.quiet)
    if not args.quiet:
        print(f"Store Security API listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
