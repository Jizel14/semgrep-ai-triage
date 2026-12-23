"""SQL injection: the user's input is pasted into the query."""

import sqlite3


def find_user(db_path, name):
    cursor = sqlite3.connect(db_path).cursor()
    cursor.execute("SELECT id, email FROM users WHERE name = '" + name + "'")
    return cursor.fetchall()


def find_by_email(cursor, email):
    cursor.execute("SELECT id FROM users WHERE email = '" + email + "'")
    return cursor.fetchone()
