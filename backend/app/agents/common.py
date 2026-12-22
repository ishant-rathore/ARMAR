"""Small helpers shared by all graph nodes."""

import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def trace_entry(
    agent: str,
    action: str,
    summary: str,
    *,
    status: str = "completed",
    duration_ms: int | None = None,
    started_at: str | None = None,
) -> dict[str, Any]:
    """One entry in the explainable agent trace (execution status + timestamp)."""
    entry: dict[str, Any] = {
        "agent": agent,
        "action": action,
        "summary": summary,
        "timestamp": utc_now_iso(),
        "status": status,
    }
    if duration_ms is not None:
        entry["duration_ms"] = duration_ms
    if started_at is not None:
        entry["started_at"] = started_at
    return entry


def guarded(
    node: Callable[[dict], dict],
    agent: str,
    fallback: Callable[[], dict],
) -> Callable[[dict], dict]:
    """Wrap a graph node so an exception becomes a recorded error, not a crash.

    The workflow keeps running with an empty result for that stage. The error
    is stored in state["errors"] and the trace so the report can show it.
    """

    def wrapper(state: dict) -> dict:
        started_at = utc_now_iso()
        started = time.perf_counter()
        try:
            result = node(state)
            duration_ms = int((time.perf_counter() - started) * 1000)
            entries = []
            for entry in result.get("trace", []):
                entries.append(
                    {
                        **entry,
                        "status": entry.get("status", "completed"),
                        "duration_ms": duration_ms,
                        "started_at": started_at,
                    }
                )
            return {**result, "trace": entries}
        except Exception as exc:  # noqa: BLE001 - keep the workflow alive and record the cause
            duration_ms = int((time.perf_counter() - started) * 1000)
            message = f"{agent}: {type(exc).__name__}: {exc}"
            return {
                **fallback(),
                "errors": [message],
                "trace": [
                    trace_entry(
                        agent,
                        "error",
                        message,
                        status="error",
                        duration_ms=duration_ms,
                        started_at=started_at,
                    )
                ],
            }

    wrapper.__name__ = node.__name__
    return wrapper
