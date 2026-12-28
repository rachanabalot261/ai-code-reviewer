import re
import sqlite3


def get_user(username: str) -> dict:
    """Get user record by username."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)  # expect: SQL_INJECTION
    return cursor.fetchone()


def orders_by_status(conn, status: str) -> list:
    """All orders with one status."""
    rows = conn.execute(f"SELECT id, total FROM orders WHERE status = '{status}'")  # expect: SQL_INJECTION
    return rows.fetchall()


def close_session(conn, token: str) -> int:
    """Delete one session and say how many rows were removed."""
    sql = "DELETE FROM sessions WHERE token = '{}'".format(token)
    cursor = conn.execute(sql)  # expect: SQL_INJECTION
    conn.commit()
    return cursor.rowcount


# Doubling the quotes only helps between quotes. Here the value stands without quotes.
def order_total(conn, order_id: str):
    """Total of one order."""
    escaped = order_id.replace("'", "''")
    return conn.execute("SELECT total FROM orders WHERE id = " + escaped).fetchone()  # expect: SQL_INJECTION


# The pattern has no end anchor, so everything may follow after the first letters.
def products_in_category(conn, category: str) -> list:
    """Products of one category."""
    if not re.match(r"[a-z]+", category):
        raise ValueError("unknown category")
    query = "SELECT * FROM products WHERE category = '%s'" % category
    return conn.execute(query).fetchall()  # expect: SQL_INJECTION


# The input ends up behind ORDER BY. It does not change the number of rows.
def products_sorted(conn, column: str) -> list:
    """Products in the order of one column."""
    return conn.execute("SELECT * FROM products ORDER BY " + column).fetchall()  # expect: SQL_INJECTION
