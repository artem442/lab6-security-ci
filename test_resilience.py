"""Перевірки стійкості до мережевих помилок, тайм-аутів і повторних запитів (завдання 5–6)."""

from __future__ import annotations

import time
import uuid

import pytest
import requests


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _request_with_retry(
    method: str,
    url: str,
    *,
    max_attempts: int = 4,
    timeout: float = 2.0,
    **kwargs,
) -> tuple[requests.Response, int]:
    """Виконує запит із контрольованими повторами у разі тимчасових помилок 502/503/504."""
    attempts = 0
    last_response: requests.Response | None = None
    for attempts in range(1, max_attempts + 1):
        response = requests.request(method, url, timeout=timeout, **kwargs)
        last_response = response
        if response.status_code not in (502, 503, 504):
            return response, attempts
        retry_after = float(response.headers.get("Retry-After", "0.05"))
        if attempts < max_attempts:
            time.sleep(min(retry_after, 0.2))
    assert last_response is not None
    return last_response, attempts


# --- Завдання 5. Перевірка тайм-аутів ---


def test_products_request_has_timeout(base_url: str) -> None:
    """Базова перевірка запиту до каталогу з явним обмеженням часу очікування."""
    try:
        response = requests.get(f"{base_url}/api/products", timeout=3)
        assert response.status_code < 500
        assert len(response.json()["products"]) >= 1
    except requests.exceptions.Timeout:
        pytest.fail("Каталог товарів не відповів у межах тайм-ауту 3 с")


def test_controlled_delay_triggers_client_timeout(base_url: str) -> None:
    """Контрольована затримка сервера (1.5 с) перехоплюється клієнтським timeout=0.3 с."""
    started = time.monotonic()
    with pytest.raises(requests.exceptions.Timeout):
        requests.get(f"{base_url}/api/test/delay", params={"seconds": "1.5"}, timeout=0.3)
    elapsed = time.monotonic() - started
    assert elapsed < 1.0, f"Клієнт очікував занадто довго: {elapsed:.2f} с"


def test_controlled_delay_within_timeout_succeeds(base_url: str) -> None:
    """Якщо відповідь вкладається в тайм-аут, запит завершується успішно."""
    response = requests.get(
        f"{base_url}/api/test/delay",
        params={"seconds": "0.1"},
        timeout=2.0,
    )
    assert response.status_code == 200
    assert response.json()["status"] == "completed"


# --- Завдання 6. Повторні запити, ідемпотентність і тимчасова недоступність ---


def test_duplicate_order_request_does_not_create_duplicate(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    """Повторний POST /api/orders із тим самим Idempotency-Key не дублює замовлення й списання."""
    products_before = {
        p["id"]: p["stock"]
        for p in requests.get(f"{base_url}/api/products", timeout=5).json()["products"]
    }
    orders_before = requests.get(
        f"{base_url}/api/orders",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    ).json()["orders"]

    idem_key = f"order-retry-{uuid.uuid4().hex}"
    payload = {
        "items": [{"product_id": 1, "quantity": 2}],
        "delivery_address": "м. Дніпро, відділення № 12",
    }
    headers = {
        **_auth_header(tokens["user_a"]),
        "Idempotency-Key": idem_key,
    }

    first = requests.post(f"{base_url}/api/orders", headers=headers, json=payload, timeout=5)
    second = requests.post(f"{base_url}/api/orders", headers=headers, json=payload, timeout=5)

    assert first.status_code == 201
    assert second.status_code == 200
    assert second.headers.get("X-Idempotent-Replay") == "true"

    first_order = first.json()
    second_order = second.json()
    assert first_order["id"] == second_order["id"]
    assert first_order["total"] == second_order["total"]

    orders_after = requests.get(
        f"{base_url}/api/orders",
        headers=_auth_header(tokens["user_a"]),
        timeout=5,
    ).json()["orders"]
    assert len(orders_after) == len(orders_before) + 1

    products_after = {
        p["id"]: p["stock"]
        for p in requests.get(f"{base_url}/api/products", timeout=5).json()["products"]
    }
    assert products_after[1] == products_before[1] - 2


def test_idempotency_key_conflict_with_different_payload(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    """Повторне використання ключа ідемпотентності з іншим складом замовлення відхиляється."""
    idem_key = f"order-conflict-{uuid.uuid4().hex}"
    headers = {
        **_auth_header(tokens["user_a"]),
        "Idempotency-Key": idem_key,
    }

    first = requests.post(
        f"{base_url}/api/orders",
        headers=headers,
        json={
            "items": [{"product_id": 1, "quantity": 1}],
            "delivery_address": "м. Дніпро, відділення № 12",
        },
        timeout=5,
    )
    assert first.status_code == 201

    conflict = requests.post(
        f"{base_url}/api/orders",
        headers=headers,
        json={
            "items": [{"product_id": 2, "quantity": 1}],
            "delivery_address": "м. Дніпро, відділення № 12",
        },
        timeout=5,
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"


def test_transient_503_recovery_with_bounded_retries(base_url: str) -> None:
    """Клієнт відновлюється після двох тимчасових відповідей 503 Service Unavailable."""
    key = f"flaky-{uuid.uuid4().hex}"
    response, attempts = _request_with_retry(
        "GET",
        f"{base_url}/api/test/flaky",
        params={"key": key, "fail_times": "2"},
        max_attempts=4,
    )
    assert response.status_code == 200
    assert attempts == 3
    assert response.json()["status"] == "recovered"


def test_idempotent_order_survives_transient_503_without_duplication(
    base_url: str,
    tokens: dict[str, str],
) -> None:
    """Повторне надсилання замовлення після двох 503 створює рівно одне замовлення."""
    idem_key = f"flaky-order-{uuid.uuid4().hex}"
    headers = {
        **_auth_header(tokens["user_a"]),
        "Idempotency-Key": idem_key,
        "X-Simulate-Transient-Failures": "2",
    }
    payload = {
        "items": [{"product_id": 3, "quantity": 1}],
        "delivery_address": "м. Дніпро, відділення № 12",
    }

    created_resp, attempts = _request_with_retry(
        "POST",
        f"{base_url}/api/orders",
        headers=headers,
        json=payload,
        max_attempts=4,
    )
    assert created_resp.status_code == 201
    assert attempts == 3

    # Додатковий повтор після успіху має повернути те саме замовлення без дублювання.
    replay_resp = requests.post(
        f"{base_url}/api/orders",
        headers=headers,
        json=payload,
        timeout=5,
    )
    assert replay_resp.status_code == 200
    assert replay_resp.headers.get("X-Idempotent-Replay") == "true"
    assert replay_resp.json()["id"] == created_resp.json()["id"]


def test_retry_stops_cleanly_on_persistent_503(base_url: str) -> None:
    """Якщо сервер залишається недоступним довше за ліміт спроб, клієнт коректно зупиняється."""
    key = f"outage-{uuid.uuid4().hex}"
    response, attempts = _request_with_retry(
        "GET",
        f"{base_url}/api/test/flaky",
        params={"key": key, "fail_times": "10"},
        max_attempts=3,
    )
    assert attempts == 3
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "SERVICE_UNAVAILABLE"
