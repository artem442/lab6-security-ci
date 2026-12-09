"""Фікстури pytest для роботи як із зовнішнім сервером (CI), так і автономно локально."""

from __future__ import annotations

import os
from collections.abc import Generator

import pytest
import requests

from store_api import start_server_in_thread

TEST_ACCOUNTS: dict[str, str] = {
    "user_a": "demo-user-a-pass",
    "user_b": "demo-user-b-pass",
    "admin": "demo-admin-pass",
}


def obtain_token(base_url: str, username: str, ttl_seconds: int = 3600) -> str:
    """Отримує свіжий Bearer-токен для навчального облікового запису."""
    response = requests.post(
        f"{base_url}/api/auth/login",
        json={
            "username": username,
            "password": TEST_ACCOUNTS[username],
            "ttl_seconds": ttl_seconds,
        },
        timeout=5,
    )
    assert response.status_code == 200, f"Не вдалося авторизувати {username}: {response.text}"
    return response.json()["access_token"]


@pytest.fixture(scope="session")
def server_base_url() -> Generator[str, None, None]:
    """Використовує зовнішній BASE_URL (у CI) або піднімає локальний сервер у потоці."""
    external_url = os.environ.get("BASE_URL")
    if external_url:
        base_url = external_url.rstrip("/")
        health = requests.get(f"{base_url}/api/health", timeout=5)
        assert health.status_code == 200
        yield base_url
        return

    server, base_url = start_server_in_thread(host="127.0.0.1", port=0, quiet=True)
    health = requests.get(f"{base_url}/api/health", timeout=5)
    assert health.status_code == 200
    yield base_url
    server.shutdown()
    server.server_close()


@pytest.fixture()
def base_url(server_base_url: str) -> str:
    """Скидає стан сховища перед кожним тестом для повної повторюваності."""
    reset_resp = requests.post(f"{server_base_url}/api/reset", timeout=5)
    assert reset_resp.status_code == 200
    return server_base_url


@pytest.fixture()
def tokens(base_url: str) -> dict[str, str]:
    """Повертає актуальні токени користувачів А, Б та адміністратора."""
    return {
        "user_a": obtain_token(base_url, "user_a"),
        "user_b": obtain_token(base_url, "user_b"),
        "admin": obtain_token(base_url, "admin"),
    }
