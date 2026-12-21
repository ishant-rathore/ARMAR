"""Small helpers shared by all graph nodes."""

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def trace_entry(agent: str, action: str, summary: str) -> dict[str, Any]:
    """One entry in the explainable agent trace."""
    return {"agent": agent, "action": action, "summary": summary, "timestamp": utc_now_iso()}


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
        try:
            return node(state)
        except Exception as exc:  # noqa: BLE001 - keep the workflow alive and record the cause
            message = f"{agent}: {type(exc).__name__}: {exc}"
            return {
                **fallback(),
                "errors": [message],
                "trace": [trace_entry(agent, "error", message)],
            }

    wrapper.__name__ = node.__name__
    return wrapper
