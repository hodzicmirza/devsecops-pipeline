"""SQLite baza sa uvijek istim početnim podacima (deterministički seed).

Baza se pravi u memoriji ili u fajlu (DB_PATH). Svako pokretanje aplikacije
i svaki test kreće od istog stanja, pa su rezultati skenera i testova
ponovljivi između pokretanja pipelinea.
"""

import hashlib
import os
import sqlite3

DB_PATH = os.environ.get("DB_PATH", "shop.db")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS orders;
        DROP TABLE IF EXISTS comments;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            price REAL NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            product_id INTEGER NOT NULL,
            quantity INTEGER NOT NULL
        );
        CREATE TABLE comments (
            id INTEGER PRIMARY KEY,
            product_id INTEGER NOT NULL,
            author TEXT NOT NULL,
            text TEXT NOT NULL
        );
        """
    )
    cur.executemany(
        "INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)",
        [
            (1, "alice", hash_password("alice123")),
            (2, "bob", hash_password("bob123")),
        ],
    )
    cur.executemany(
        "INSERT INTO products (id, name, price) VALUES (?, ?, ?)",
        [
            (1, "Radna jakna", 89.90),
            (2, "Radne hlace", 59.50),
            (3, "Zastitne cipele", 120.00),
            (4, "Radne rukavice", 12.30),
        ],
    )
    cur.executemany(
        "INSERT INTO orders (id, user_id, product_id, quantity) VALUES (?, ?, ?, ?)",
        [
            (1, 1, 1, 2),
            (2, 1, 3, 1),
            (3, 2, 2, 5),
        ],
    )
    cur.executemany(
        "INSERT INTO comments (id, product_id, author, text) VALUES (?, ?, ?, ?)",
        [(1, 1, "alice", "Odlicna jakna.")],
    )
    conn.commit()
    conn.close()
