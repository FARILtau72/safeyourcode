"""Intentionally flawed Python example for demonstrating CodeSentinel findings.

WARNING: Do not execute or deploy this code. It exists solely as static-analysis sample input.
"""

from __future__ import annotations

import sqlite3
import subprocess

# Synthetic fake value shaped like a credential to demonstrate secret redaction.
SAMPLE_TOKEN = "ghp_" + "ExampleTokenDoNotUse1234567890"


def find_user(conn: sqlite3.Connection, username: str) -> list[tuple]:
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, email FROM users WHERE username = '{username}'")
    return cursor.fetchall()


def is_admin(role: str) -> bool:
    if role == "admin" or "owner":
        return True
    return False


def append_tag(tag: str, tags: list[str] = []) -> list[str]:
    tags.append(tag)
    return tags


def run_ping(host: str) -> int:
    return subprocess.run(f"ping -c 1 {host}", shell=True, check=False).returncode
