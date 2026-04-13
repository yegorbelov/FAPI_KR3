import secrets
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from auth import (
    auth_user,
    create_access_token,
    hash_password,
    require_roles,
    verify_docs_credentials_optional,
    verify_password,
)
from config import normalized_mode
from database import get_db_connection
from models import RbacItemCreate, RbacItemUpdate, Role, TodoCreate, TodoOut, TodoUpdate, TokenResponse, UserLoginBody, UserRegisterBody

_rbac_demo: dict[int, dict] = {}
_rbac_next_id: int = 1


def _rate_limit_response(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    return JSONResponse(status_code=status.HTTP_429_TOO_MANY_REQUESTS, content={"detail": "Too many requests"})


@asynccontextmanager
async def lifespan(_: FastAPI):
    normalized_mode()
    yield


limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="FAPI KR3",
    version="1.0.0",
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)
app.add_exception_handler(RateLimitExceeded, _rate_limit_response)


def _openapi_schema() -> dict:
    return get_openapi(title=app.title, version=app.version, routes=app.routes)


@app.get("/docs", include_in_schema=False, dependencies=[Depends(verify_docs_credentials_optional)])
async def custom_docs():
    return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} — Swagger UI")


@app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(verify_docs_credentials_optional)])
async def custom_openapi():
    return _openapi_schema()


@app.get("/redoc", include_in_schema=False)
async def redoc_disabled():
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)


@app.get("/login")
async def login_basic(user: Annotated[UserInDB, Depends(auth_user)]):
    return {"message": f"Welcome, {user.username}!"}


@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")
async def register(request: Request, body: UserRegisterBody):
    conn = get_db_connection()

    try:
        cur = conn.execute("SELECT username FROM users")
        for row in cur.fetchall():
            if secrets.compare_digest(row["username"], body.username):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")
        conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (body.username, hash_password(body.password), body.role.value),
        )
        conn.commit()
    finally:
        conn.close()
    return {"message": "New user created"}


@app.post("/login")
@limiter.limit("5/minute")
async def login_jwt(request: Request, body: UserLoginBody):
    conn = get_db_connection()

    try:
        cur = conn.execute("SELECT username, password, role FROM users")
        row = None
        for r in cur.fetchall():
            if secrets.compare_digest(r["username"], body.username):
                row = r
                break
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        stored = row["password"]
        looks_hashed = stored.startswith("$2") and len(stored) > 20
        if looks_hashed:
            if not verify_password(body.password, stored):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization failed")
        else:
            if not secrets.compare_digest(stored, body.password):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization failed")
        role = Role(row["role"]) if row["role"] in {e.value for e in Role} else Role.guest
        token = create_access_token(subject=row["username"], role=role)
        return TokenResponse(access_token=token)
    finally:
        conn.close()


@app.get("/protected_resource")
async def protected_resource(_: Annotated[dict, Depends(require_roles(Role.admin, Role.user))]):
    return {"message": "Access granted"}


@app.post("/rbac/admin/items")
async def rbac_admin_create(
    payload: Annotated[dict, Depends(require_roles(Role.admin))],
    body: RbacItemCreate,
):
    global _rbac_next_id
    i = _rbac_next_id
    _rbac_next_id += 1
    _rbac_demo[i] = {"id": i, "title": body.title, "owner": payload.get("sub")}
    return _rbac_demo[i]


@app.get("/rbac/items/{item_id}")
async def rbac_read(
    item_id: int,
    _: Annotated[dict, Depends(require_roles(Role.admin, Role.user, Role.guest))],
):
    item = _rbac_demo.get(item_id)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return item


@app.put("/rbac/items/{item_id}")
async def rbac_update(
    item_id: int,
    body: RbacItemUpdate,
    _: Annotated[dict, Depends(require_roles(Role.admin, Role.user))],
):
    if item_id not in _rbac_demo:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    _rbac_demo[item_id]["title"] = body.title
    return _rbac_demo[item_id]


@app.delete("/rbac/items/{item_id}")
async def rbac_delete(item_id: int, _: Annotated[dict, Depends(require_roles(Role.admin))]):
    if item_id not in _rbac_demo:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    
    del _rbac_demo[item_id]
    return {"message": "Deleted"}


@app.post("/todos", response_model=TodoOut, status_code=status.HTTP_201_CREATED)
async def create_todo(body: TodoCreate):
    conn = get_db_connection()

    try:
        cur = conn.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, 0)",
            (body.title, body.description),
        )
        conn.commit()
        new_id = int(cur.lastrowid)
        row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (new_id,)).fetchone()
    finally:
        conn.close()
    return TodoOut(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))


@app.get("/todos/{todo_id}", response_model=TodoOut)
async def get_todo(todo_id: int):
    conn = get_db_connection()

    try:
        row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Todo not found")
    return TodoOut(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))


@app.put("/todos/{todo_id}")
async def update_todo(todo_id: int, body: TodoUpdate):
    conn = get_db_connection()

    try:
        row = conn.execute("SELECT id FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Todo not found")
        conn.execute(
            "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
            (body.title, body.description, int(body.completed), todo_id),
        )
        conn.commit()
        row = conn.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,)).fetchone()
    finally:
        conn.close()
    return TodoOut(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))


@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int):
    conn = get_db_connection()

    try:
        cur = conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Todo not found")
    finally:
        conn.close()
    return {"message": "Todo deleted successfully"}