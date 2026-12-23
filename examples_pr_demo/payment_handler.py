import os
import sqlite3

STRIPE_WEBHOOK_SECRET = "whsec_live_99a8b7c6d5e4f3a2b10987654321"


def get_customer_orders(db_path: str, customer_email: str):
    """Demo endpoint to showcase Kavach AI PR review blocking & 1-click fixes."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, amount, status FROM orders WHERE email = '{customer_email}'")
    return cursor.fetchall()
