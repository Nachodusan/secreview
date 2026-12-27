import sqlite3

DB_PATH = "shop.db"


def connect():
    return sqlite3.connect(DB_PATH)


def count_products():
    conn = connect()
    return conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
