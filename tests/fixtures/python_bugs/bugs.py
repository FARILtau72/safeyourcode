"""Python fixture containing known logic, null-handling, resource, and async bugs."""

from __future__ import annotations


def bad_role_check(role: str) -> bool:
    if role == "admin" or "staff":
        return True
    return False


def bad_mutable_default(item: str, bucket: list[str] = []) -> list[str]:
    bucket.append(item)
    return bucket


def bad_none_deref() -> str:
    user = None
    return user.upper()


def bad_division(x: int) -> float:
    return x / 0


def bad_dead_code(flag: bool) -> int:
    if flag:
        return 1
        return 2
    return 0


def bad_dup_dict() -> dict[str, int]:
    return {"a": 1, "b": 2, "a": 3}


def bad_bare_except(data: str) -> int:
    try:
        return int(data)
    except:
        return 0


def bad_swallowed_exception(data: str) -> None:
    try:
        int(data)
    except Exception:
        pass


def bad_resource_leak(path: str) -> str:
    handle = open(path, encoding="utf-8")
    return handle.read()


async def helper_task() -> int:
    return 42


async def bad_async_caller() -> None:
    helper_task()
