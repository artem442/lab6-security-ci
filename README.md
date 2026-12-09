# Лабораторна робота № 6 — Тестування безпеки веб-застосунків, стійкості до мережевих помилок та інтеграція тестів у CI/CD

Навчальний проєкт із дисципліни «Тестування ІКТ» (група ТЗ-24-2, спеціальність 125 «Кібербезпека та захист інформації»).

## Склад проєкту

- `store_api.py` — контрольований навчальний REST API інтернет-магазину з Bearer-автентифікацією, RBAC, захистом від IDOR, фільтрацією чутливих полів, rate limiting, ідемпотентністю замовлень та симуляцією мережевих збоїв.
- `security_checklist.md` — чек-лист безпеки інтернет-магазину (12 перевірок).
- `conftest.py` — фікстури `pytest` для запуску тестів як проти зовнішнього сервера (`BASE_URL`), так і автономно.
- `test_security.py` — автотести автентифікації, авторизації, IDOR, витоку даних, прострочених запитів та rate limiting.
- `test_resilience.py` — автотести тайм-аутів, повторних запитів (`Idempotency-Key`) і тимчасових помилок `503`.
- `.github/workflows/tests.yml` — workflow GitHub Actions для автоматичного запуску тестів при `push` і `pull_request`.

## Запуск локально

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
```

## Запуск у режимі CI (із запущеним сервером на `localhost:8000`)

```bash
python store_api.py --host 127.0.0.1 --port 8000 --quiet &
BASE_URL=http://127.0.0.1:8000 python -m pytest -v
```
