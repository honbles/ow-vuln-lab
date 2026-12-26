"""catalog-python: products and prices; the second step of every checkout.

INTENTIONALLY VULNERABLE TEST APPLICATION. Never expose it to a network you don't control.
Calls: POST /api/checkout -> orders-go /api/orders
"""
import base64
import hashlib
import os
import pickle
import re
import sqlite3
import subprocess

import jwt
import requests
from flask import Flask, jsonify, render_template_string, request, send_file

BASE = os.path.dirname(os.path.abspath(__file__))
FILES = os.path.join(BASE, "..", "..", "files", "public")
ORDERS_URL = os.environ.get("ORDERS_URL", "http://127.0.0.1:8103")

# root and instance folders given, so Flask 2.2 doesn't look them up (pkgutil.get_loader is gone in Python 3.14)
app = Flask(__name__, root_path=BASE, instance_path=os.path.join(BASE, "instance"))
app.secret_key = "catalog-flask-secret-key"  # hard-coded secret, on purpose
JWT_SECRET = "catalog-jwt-secret"
DB_PASSWORD = "Catalog#2026!"  # fake: the database has no password


def db():
    conn = sqlite3.connect(os.path.join(BASE, "catalog.db"))
    conn.row_factory = sqlite3.Row
    return conn


with db() as c:
    c.executescript("""
        CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL, description TEXT);
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    """)
    if not c.execute("SELECT COUNT(*) FROM products").fetchone()[0]:
        c.executemany("INSERT INTO products (name, price, description) VALUES (?, ?, ?)",
                      [("Lamp", 19.99, "A desk lamp"), ("Chair", 89.0, "An office chair"), ("Mug", 7.5, "A coffee mug")])
        md5 = lambda s: hashlib.md5(s.encode()).hexdigest()  # weak hashing, on purpose
        c.executemany("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                      [("alice", md5("correct-horse"), "customer"), ("admin", md5("admin123"), "admin")])


@app.get("/health")
def health():
    return jsonify(ok=True, service="catalog-python")


@app.post("/login")
def login():
    """SQL injection: the values are formatted into the query."""
    body = request.get_json(silent=True) or request.form
    user, pw = body.get("username", ""), body.get("password", "")
    sql = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
    row = db().execute(sql, (user, hashlib.md5(pw.encode()).hexdigest())).fetchone()
    if not row:
        return jsonify(error="invalid credentials"), 401
    return jsonify(token=jwt.encode({"id": row["id"], "role": row["role"]}, JWT_SECRET, algorithm="HS256").decode())


@app.get("/products")
def products():
    """SQL injection through the sort order and the search."""
    q = request.args.get("q", "")
    order = request.args.get("sort", "name")
    if order not in ("id", "name", "price", "description"):
        order = "name"
    rows = db().execute("SELECT * FROM products WHERE name LIKE ? ORDER BY " + order, ("%" + q + "%",)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/products/<pid>")
def product(pid):
    row = db().execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    return jsonify(dict(row) if row else {})


@app.get("/hello")
def hello():
    """Server-side template injection: the name becomes part of the template."""
    name = request.args.get("name", "guest")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.get("/cart")
def cart():
    """Insecure deserialisation: the cart cookie is unpickled."""
    raw = request.cookies.get("cart")
    if not raw:
        return jsonify(items=[])
    return jsonify(items=pickle.loads(base64.b64decode(raw)))


@app.get("/files")
def files():
    """Path traversal: the name is joined without a check."""
    return send_file(os.path.join(FILES, request.args.get("name", "welcome.txt")))


@app.get("/fetch")
def fetch():
    """SSRF: fetches any address it is given."""
    r = requests.get(request.args.get("url", "http://127.0.0.1:8102/health"), timeout=5)
    return r.text[:2000], r.status_code


@app.get("/ping")
def ping():
    """Command injection: the host goes into a shell."""
    host = request.args.get("host", "127.0.0.1")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,253}", host):
        return "invalid host", 400, {"Content-Type": "text/plain"}
    out = subprocess.run(["ping", "-c", "1", host], shell=False,
                         capture_output=True, text=True, timeout=10)
    return out.stdout + out.stderr, 200, {"Content-Type": "text/plain"}


@app.get("/admin/export")
def export():
    """Broken access control: every user and hash, no sign-in."""
    return jsonify([dict(r) for r in db().execute("SELECT * FROM users").fetchall()])


@app.post("/api/checkout")
def checkout():
    body = request.get_json(silent=True) or {}
    pid, qty = int(body.get("product_id", 1)), int(body.get("qty", 1))
    row = db().execute("SELECT id, name, price FROM products WHERE id = ?", (pid,)).fetchone()
    if not row:
        return jsonify(error="no such product"), 404
    amount = round(row["price"] * qty, 2)
    r = requests.post(ORDERS_URL + "/api/orders", json={"product_id": pid, "product": row["name"], "qty": qty, "amount": amount}, timeout=15)
    return jsonify(catalog={"product": row["name"], "amount": amount}, **r.json()), r.status_code


if __name__ == "__main__":
    app.run(host=os.environ.get("BIND", "127.0.0.1"), port=int(os.environ.get("PORT", "8102")),
            debug=os.environ.get("LAB_DEBUG") == "1", threaded=True)
