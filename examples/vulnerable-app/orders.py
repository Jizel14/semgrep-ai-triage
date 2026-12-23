"""Looks like SQL injection, but only a constant is concatenated."""

TABLE = "orders"


def get_order(cursor, order_id):
    cursor.execute("SELECT * FROM " + TABLE + " WHERE id = ?", (order_id,))
    return cursor.fetchone()
