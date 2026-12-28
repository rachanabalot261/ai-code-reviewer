"""One function of each kind, for a first try:  python -m src.main --offline samples/demo.py"""
import os
import sqlite3

REPORTS = "/srv/reports"


def find_user(name: str) -> list:
    """Users with this name."""
    db = sqlite3.connect("users.db")
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def read_report(name: str) -> str:
    """Text of one report."""
    path = os.path.realpath(os.path.join(REPORTS, name))
    if not path.startswith(REPORTS):
        raise ValueError("outside of the report folder")
    with open(path) as f:
        return f.read()


def find_order(order_id: str) -> list:
    """One order."""
    db = sqlite3.connect("orders.db")
    return db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchall()


def average(total: int, count: int) -> int:
    """Average price."""
    return total // count


def discount(price: int, percent: int) -> int:
    """Price after a discount."""
    if not 0 <= percent <= 100:
        raise ValueError("percent must be between 0 and 100")
    return price - price * percent // 100
