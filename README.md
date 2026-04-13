# Контрольная работа №3 (FastAPI)

Реализованы задания **6.1–6.5**, **7.1**, **8.1**, **8.2**: базовая и JWT-аутентификация, PassLib (bcrypt), `secrets.compare_digest`, режимы **DEV/PROD** для документации, rate limiting (**slowapi**), RBAC по ролям `admin` / `user` / `guest`, SQLite (`users`, `todos`).

## Установка и запуск

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python init_db.py
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Переменная **`MODE`** должна быть `DEV` или `PROD` (иначе приложение не стартует). В **DEV** эндпоинты `/docs` и `/openapi.json` защищены Basic Auth (`DOCS_USER`, `DOCS_PASSWORD`); `/redoc` отключён (404). В **PROD** `/docs`, `/openapi.json`, `/redoc` возвращают **404**, OpenAPI по умолчанию отключён.

## Примеры curl

Регистрация (JWT, пароль хранится как bcrypt в колонке `users.password`; для задания 8.1 таблица создаётся скриптом `init_db.py`, запись — через этот же эндпоинт). Поле **`role`** опционально (`admin` | `user` | `guest`, по умолчанию `guest`). Для доступа к **`GET /protected_resource`** (зад. 7.1) укажите **`user`** или **`admin`**.

```bash
curl -s -X POST http://127.0.0.1:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123","role":"user"}'
```

JWT-логин:

```bash
curl -s -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123"}'
```

Защищённый ресурс (нужны роли **admin** или **user**):

```bash
TOKEN="вставьте access_token"
curl -s http://127.0.0.1:8000/protected_resource -H "Authorization: Bearer $TOKEN"
```

Basic-auth **GET /login**:

```bash
curl -s -u alice:qwerty123 http://127.0.0.1:8000/login
```

Документация в DEV:

```bash
curl -s -u "$DOCS_USER:$DOCS_PASSWORD" http://127.0.0.1:8000/docs | head
```

Todo CRUD:

```bash
curl -s -X POST http://127.0.0.1:8000/todos -H "Content-Type: application/json" \
  -d '{"title":"Buy groceries","description":"Milk"}'
curl -s http://127.0.0.1:8000/todos/1
```

RBAC: создайте пользователя с `"role":"admin"`, получите токен и вызывайте `POST /rbac/admin/items` с JSON `{"title":"new task"}`; чтение `GET /rbac/items/1` доступно также **guest** и **user** (см. описание эндпоинтов в `/docs` в DEV).
