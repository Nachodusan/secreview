import sqlite3

DB_PATH = "shop.db"


def connect():
    return sqlite3.connect(DB_PATH)


def count_products():
    conn = connect()
    return conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]


def search_products(term):
    conn = connect()
    query = "SELECT id, name FROM products WHERE name LIKE '%" + term + "%'"
    return conn.execute(query).fetchall()


def search_products_safe(term):
    conn = connect()
    pattern = "%" + term + "%"
    return conn.execute("SELECT id, name FROM products WHERE name LIKE ?", (pattern,)).fetchall()
