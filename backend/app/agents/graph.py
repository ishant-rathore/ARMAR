"""LangGraph orchestration for the five-agent ARMAR MVP workflow.

Run order:
  sentinel -> deception -> investigator -> intelligence -> defense -> approval gate

The approval gate sets the incident status. Human approval and action
execution are separate steps and are not implemented in this skeleton.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from langgraph.graph import END, StateGraph

from . import deception, defense, intelligence, investigator, sentinel
from .common import guarded, trace_entry
from .state import IncidentState

ORCHESTRATOR = "Orchestrator"


def approval_gate_node(state: IncidentState) -> dict[str, Any]:
    if state.get("requires_approval"):
        return {
            "status": "pending_approval",
            "approval_status": "pending",
            "trace": [
                trace_entry(
                    ORCHESTRATOR,
                    "approval_gate",
                    "High-impact action recommended. Status set to pending_approval. A human decision is required.",
                )
            ],
        }
    return {
        "status": "analyzed",
        "approval_status": "not_required",
        "trace": [trace_entry(ORCHESTRATOR, "approval_gate", "No approval needed. Status set to analyzed.")],
    }


def route_after_defense(state: IncidentState) -> str:
    return "approval_gate" if state.get("requires_approval") else END


def build_graph():
    graph = StateGraph(IncidentState)

    graph.add_node(
        "sentinel",
        guarded(sentinel.sentinel_node, sentinel.AGENT, lambda: {"detections": {}}),
    )
    graph.add_node(
        "deception",
        guarded(deception.deception_node, deception.AGENT, lambda: {"deception": {}}),
    )
    graph.add_node(
        "investigator",
        guarded(investigator.investigator_node, investigator.AGENT, lambda: {"investigation": {}}),
    )
    graph.add_node(
        "intelligence",
        guarded(intelligence.intelligence_node, intelligence.AGENT, lambda: {"intelligence": {}, "risk": {}}),
    )
    graph.add_node(
        "defense",
        guarded(defense.defense_node, defense.AGENT, lambda: {"response": {}, "report": {}, "requires_approval": False}),
    )
    graph.add_node("approval_gate", approval_gate_node)

    graph.set_entry_point("sentinel")
    graph.add_edge("sentinel", "deception")
    graph.add_edge("deception", "investigator")
    graph.add_edge("investigator", "intelligence")
    graph.add_edge("intelligence", "defense")
    graph.add_conditional_edges(
        "defense",
        route_after_defense,
        {"approval_gate": "approval_gate", END: END},
    )
    graph.add_edge("approval_gate", END)

    return graph.compile()


@lru_cache
def get_graph():
    return build_graph()
