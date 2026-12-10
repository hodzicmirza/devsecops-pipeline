"""Mala web prodavnica radne opreme (REST API + par HTML stranica).

Aplikacija je NAMJERNO RANJIVA i služi isključivo kao sistem pod testom (SUT)
za projekat iz DevSecOps-a. Pokreće se samo lokalno ili unutar CI okruženja.
Spisak ubačenih propusta je u docs/RANJIVOSTI.md.
"""

import traceback

import jwt
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from jinja2 import Template
from pydantic import BaseModel

from app.db import get_conn, hash_password, init_db

JWT_SECRET = "super-tajni-kljuc-2026"
JWT_ALGORITHM = "HS256"

app = FastAPI(title="Radna oprema shop", version="1.0.0", debug=True)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()


@app.exception_handler(Exception)
async def unhandled_exception(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"error": str(exc), "trace": traceback.format_exc()},
    )


HOME_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="bs">
<head><meta charset="utf-8"><title>Radna oprema shop</title></head>
<body>
  <h1>Radna oprema shop</h1>
  <ul>
    <li><a href="/products">Svi proizvodi</a></li>
    <li><a href="/search?q=jakna">Pretraga: jakna</a></li>
    <li><a href="/products/1">Proizvod 1</a></li>
    <li><a href="/products/1/comments">Komentari za proizvod 1</a></li>
    <li><a href="/hello?name=gost">Pozdrav</a></li>
    <li><a href="/docs">API dokumentacija</a></li>
  </ul>
  <p>Ukupno proizvoda: {{ count }}</p>
</body>
</html>"""
)


class LoginRequest(BaseModel):
    username: str
    password: str


class CommentRequest(BaseModel):
    author: str
    text: str


def current_user_id(authorization: str | None) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Nedostaje token")
    token = authorization.removeprefix("Bearer ")
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Neispravan token")
    return int(payload["sub"])


@app.get("/", response_class=HTMLResponse)
def home():
    conn = get_conn()
    count = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
    conn.close()
    response = HTMLResponse(HOME_TEMPLATE.render(count=count))
    response.set_cookie("visitor_id", "guest-0001")
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/login")
def login(body: LoginRequest):
    conn = get_conn()
    row = conn.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (body.username,)
    ).fetchone()
    conn.close()
    if row is None or row["password_hash"] != hash_password(body.password):
        raise HTTPException(status_code=401, detail="Pogresno korisnicko ime ili lozinka")
    token = jwt.encode({"sub": str(row["id"])}, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return {"access_token": token, "token_type": "bearer"}


@app.get("/products")
def list_products():
    conn = get_conn()
    rows = conn.execute("SELECT id, name, price FROM products ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.get("/products/{product_id}")
def get_product(product_id: int):
    conn = get_conn()
    row = conn.execute(
        "SELECT id, name, price FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    conn.close()
    return {"id": row["id"], "name": row["name"], "price": row["price"]}


@app.get("/search")
def search(q: str = ""):
    conn = get_conn()
    query = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
    rows = conn.execute(query).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.get("/hello", response_class=HTMLResponse)
def hello(name: str = "gost"):
    return HTMLResponse(f"<html><body><h1>Zdravo, {name}!</h1></body></html>")


@app.get("/products/{product_id}/comments")
def list_comments(product_id: int):
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, author, text FROM comments WHERE product_id = ? ORDER BY id",
        (product_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/products/{product_id}/comments", status_code=201)
def add_comment(product_id: int, body: CommentRequest):
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO comments (product_id, author, text) VALUES (?, ?, ?)",
        (product_id, body.author, body.text),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return {"id": new_id, "author": body.author, "text": body.text}


@app.get("/orders/{order_id}")
def get_order(order_id: int, authorization: str | None = Header(default=None)):
    current_user_id(authorization)
    conn = get_conn()
    row = conn.execute(
        "SELECT o.id, o.user_id, o.quantity, p.name AS product, p.price "
        "FROM orders o JOIN products p ON p.id = o.product_id WHERE o.id = ?",
        (order_id,),
    ).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Narudzba ne postoji")
    return dict(row)
