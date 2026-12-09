"""Автоматизовані перевірки безпеки веб-API інтернет-магазину (завдання 2–4).

Охоплює:
- перевірку автентифікації (без токена, невалідний, прострочений, коректний токен);
- рольове розмежування прав доступу (customer проти admin);
- перевірку захисту від IDOR на читання та зміну чужих замовлень;
- контроль відсутності витоку конфіденційних полів у відповідях API;
- обробку пошкоджених і прострочених запитів та обмеження частоти логіну.
"""

from __future__ import annotations

import time

import requests

from conftest import obtain_token

FORBIDDEN_SENSITIVE_FIELDS = {
    "password",
    "password_hash",
    "secret_key",
    "api_secret",
    "signing_key",
    "access_token",
    "refresh_token",
    "token",
    "internal_notes",
    "internal_audit_flag",
    "traceback",
    "stack_trace",
}


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --- Завдання 2. Автентифікація та рольова авторизація ---


def test_protected_endpoint_without_token(base_url: str) -> None:
    response = requests.get(f"{base_url}/api/profile", timeout=5)
    assert response.status_code in (401, 403)
    assert response.json()["error"]["code"] == "MISSING_TOKEN"


def test_protected_endpoint_with_invalid_token(base_url: str) -> None:
    response = requests.get(
        f"{base_url}/api/profile",
        headers=_auth_header("invalid.forged.token"),
        timeout=5,
    )
    assert response.status_code in (401, 403)
    assert response.json()["error"]["code"] == "INVALID_TOKEN"


def test_protected_endpoint_with_malformed_auth_header(base_url: str) -> None:
    response = requests.get(
        f"{base_url}/api/profile",
        headers={"Authorization": "Basic dXNlcjpwYXNz"},
        timeout=5,
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_AUTH_HEADER"


def test_protected_endpoint_with_expired_token(base_url: str) -> None:
    expired_token = obtain_token(base_url, "user_a", ttl_seconds=-10)
    response = requests.get(
        f"{base_url}/api/profile",
        headers=_auth_header(expired_token),
        timeout=5,
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "TOKEN_EXPIRED"


def test_protected_endpoint_with_valid_token(base_url: str, tokens: dict[str, str]) -> None:
    response = requests.get(
        f"{base_url}/api/profile",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "user_a"
    assert data["role"] == "customer"


def test_regular_user_cannot_access_admin_endpoint(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    response = requests.get(
        f"{base_url}/api/admin/orders",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"


def test_admin_can_access_admin_endpoint(base_url: str, tokens: dict[str, str]) -> None:
    response = requests.get(
        f"{base_url}/api/admin/orders",
        headers=_auth_header(tokens["admin"]),
        timeout=5,
    )
    assert response.status_code == 200
    order_ids = {order["id"] for order in response.json()["orders"]}
    assert {1001, 1002}.issubset(order_ids)


# --- Завдання 3. Розмежування прав доступу та захист від IDOR ---


def test_user_a_can_read_own_order(base_url: str, tokens: dict[str, str]) -> None:
    response = requests.get(
        f"{base_url}/api/orders/1001",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code == 200
    order = response.json()
    assert order["id"] == 1001
    assert order["owner_username"] == "user_a"


def test_user_b_can_read_own_order(base_url: str, tokens: dict[str, str]) -> None:
    response = requests.get(
        f"{base_url}/api/orders/1002",
        headers=_auth_header(tokens["user_b"]),
        timeout=5,
    )
    assert response.status_code == 200
    order = response.json()
    assert order["id"] == 1002
    assert order["owner_username"] == "user_b"


def test_user_a_cannot_access_another_users_order(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    response = requests.get(
        f"{base_url}/api/orders/1002",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code in (403, 404)
    body_text = response.text.lower()
    assert "user_b" not in body_text
    assert "київ" not in body_text


def test_user_b_cannot_modify_another_users_order(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    attack = requests.patch(
        f"{base_url}/api/orders/1001",
        headers=_auth_header(tokens["user_b"]),
        json={"delivery_address": "м. Одеса, чужа адреса", "status": "cancelled"},
        timeout=5,
    )
    assert attack.status_code in (403, 404)

    # Переконуємося, що дані замовлення користувача А залишилися без змін.
    verify = requests.get(
        f"{base_url}/api/orders/1001",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert verify.status_code == 200
    order = verify.json()
    assert order["status"] == "confirmed"
    assert order["delivery_address"] == "м. Дніпро, відділення № 12"


def test_orders_list_exposes_only_current_users_orders(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    response = requests.get(
        f"{base_url}/api/orders",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code == 200
    orders = response.json()["orders"]
    assert all(order["owner_username"] == "user_a" for order in orders)
    assert all(order["id"] != 1002 for order in orders)


# --- Завдання 4. Перевірка витоку конфіденційних даних ---


def test_profile_response_does_not_expose_sensitive_fields(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    response = requests.get(
        f"{base_url}/api/profile",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code == 200
    data = response.json()
    exposed = FORBIDDEN_SENSITIVE_FIELDS.intersection(data.keys())
    assert not exposed, f"Виявлено витік чутливих полів профілю: {exposed}"
    assert "pbkdf2" not in response.text.lower()


def test_order_response_does_not_expose_internal_or_sensitive_fields(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    response = requests.get(
        f"{base_url}/api/orders/1001",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    )
    assert response.status_code == 200
    data = response.json()
    exposed = FORBIDDEN_SENSITIVE_FIELDS.intersection(data.keys())
    assert not exposed, f"Виявлено витік службових полів замовлення: {exposed}"
    assert "risk_score" not in response.text


def test_error_responses_do_not_leak_internal_details(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    responses = [
        requests.get(f"{base_url}/api/profile", timeout=5),
        requests.get(
            f"{base_url}/api/orders/not-an-int",
            headers=_auth_header(tokens["user_a"]),
            timeout=5,
        ),
        requests.post(
            f"{base_url}/api/orders",
            headers={**_auth_header(tokens["user_a"]), "Content-Type": "application/json"},
            data="{broken json",
            timeout=5,
        ),
    ]
    for resp in responses:
        assert resp.status_code < 500
        lowered = resp.text.lower()
        assert "traceback" not in lowered
        assert "password_hash" not in lowered
        assert "store_api.py" not in lowered


# --- Додаткові перевірки: некоректні/прострочені запити та Rate Limiting ---


def test_malformed_json_rejected_safely(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    response = requests.post(
        f"{base_url}/api/orders",
        headers={
            **_auth_header(tokens["user_a"]),
            "Content-Type": "application/json",
        },
        data='{"items": [broken}',
        timeout=5,
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_JSON"


def test_expired_request_timestamp_rejected(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    stale_timestamp = str(int(time.time()) - 900)
    response = requests.post(
        f"{base_url}/api/orders",
        headers={
            **_auth_header(tokens["user_a"]),
            "X-Request-Timestamp": stale_timestamp,
        },
        json={
            "items": [{"product_id": 1, "quantity": 1}],
            "delivery_address": "м. Дніпро, відділення № 12",
        },
        timeout=5,
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "REQUEST_EXPIRED"


def test_login_rate_limiting_blocks_brute_force(base_url: str) -> None:
    for _ in range(5):
        failed = requests.post(
            f"{base_url}/api/auth/login",
            json={"username": "user_a", "password": "wrong-password"},
            timeout=5,
        )
        assert failed.status_code == 401

    blocked = requests.post(
        f"{base_url}/api/auth/login",
        json={"username": "user_a", "password": "wrong-password"},
        timeout=5,
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "RATE_LIMITED"
    assert "Retry-After" in blocked.headers
