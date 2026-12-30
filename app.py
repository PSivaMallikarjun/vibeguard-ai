"""Deliberately unsafe fictional sample for local static tests only."""
import subprocess
def unsafe_command(value):
    return subprocess.run(value, shell=True)
def unsafe_query(cursor, user):
    cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")
def health():
    return {"status":"ok"}
