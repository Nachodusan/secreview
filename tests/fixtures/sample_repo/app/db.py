import sqlite3

DB_PATH = "users.db"


def connect():
    return sqlite3.connect(DB_PATH)


def find_user(name):
    conn = connect()
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return run_query(conn, query)


def find_user_safe(name):
    conn = connect()
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def run_query(conn, sql):
    cursor = conn.cursor()
    cursor.execute(sql)
    return cursor.fetchall()


class UserRepo:
    def __init__(self, conn):
        self.conn = conn

    def by_id(self, user_id):
        return self._fetch("SELECT * FROM users WHERE id = " + str(user_id))

    def _fetch(self, sql):
        return run_query(self.conn, sql)
