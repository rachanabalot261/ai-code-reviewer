import sqlite3

TABLES = {"user": "users", "order": "orders"}


def get_user(username: str) -> dict:
    """Get user record by username."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchone()


def orders_by_status(conn, status: str) -> list:
    """All orders with one status."""
    rows = conn.execute("SELECT id, total FROM orders WHERE status = :status", {"status": status})
    return rows.fetchall()


def order_total(conn, order_id: str):
    """Total of one order."""
    return conn.execute(f"SELECT total FROM orders WHERE id = {int(order_id)}").fetchone()


def products_sorted(conn, column: str) -> list:
    """Products in the order of one column."""
    if column not in {"name", "price"}:
        raise ValueError("unknown column")
    return conn.execute("SELECT * FROM products ORDER BY " + column).fetchall()


# The text of the query depends on the number of ids, not on the ids.
def orders_by_ids(conn, ids: list) -> list:
    """The orders with the given ids."""
    marks = ",".join("?" for _ in ids)
    return conn.execute(f"SELECT * FROM orders WHERE id IN ({marks})", ids).fetchall()


# The input only selects one of two fixed names.
def count_rows(conn, kind: str) -> int:
    """Number of rows in one table."""
    return conn.execute(f"SELECT count(*) FROM {TABLES[kind]}").fetchone()[0]
