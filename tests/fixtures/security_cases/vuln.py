"""Python security fixture for injection, unsafe deserialization, and shell execution."""

from __future__ import annotations

import hashlib
import pickle
import sqlite3
import subprocess
import tempfile

import yaml


def unsafe_sql(conn: sqlite3.Connection, user_id: str) -> list[tuple]:
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM accounts WHERE id = '{user_id}'")
    return cursor.fetchall()


def unsafe_eval(expr: str):
    return eval(expr)


def unsafe_pickle(blob: bytes):
    return pickle.loads(blob)


def unsafe_yaml(raw: str):
    return yaml.load(raw)


def unsafe_shell(host: str) -> int:
    return subprocess.run(f"echo {host}", shell=True, check=False).returncode


def weak_hash(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def insecure_temp() -> str:
    return tempfile.mktemp()
