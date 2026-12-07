#!/usr/bin/env python3
"""Governance events write their flat scalar fields first (4.33.0).

Splunk extracts JSON fields automatically from the first 5000 bytes of an
event. TA-client-value's data contract ("Event size") asks for the flat
scalars (theme, agent_surface, tool_name, tool_decision, enduser_id,
user_type, usage_*, policy_blocked, latency_ms, identity_*, ...) ahead of
``input_messages`` / ``output_messages``. ``create_governance_log`` now
writes them first, for every theme (``log_schemas.flat_scalars_first``).

This is the one deliberate cross-theme change of 4.33.0, and it is order
only. For every registered theme and every event type the logger builds, this
suite builds the event twice -- with the reordering and with it switched off
(the order up to 4.32.0) -- and checks that the key set and every value are
identical, and that the only difference is where the scalars sit.

Run: venv/bin/python tests/test_event_field_order.py
"""
import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["OTEL_ENABLED"] = "false"
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"

from backend.agents.themes import THEMES  # noqa: E402
from backend.logging import log_schemas  # noqa: E402

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


#: The eight themes that existed before 4.33.0: their events must be what they
#: were, key for key and value for value.
EXISTING_THEMES = ("medadvice", "taxadvice", "benefitsadvice", "legaladvice", "financeadvice",
                   "telecomchatbot", "retail", "manufacturing")

#: Fields the TA filters or counts on, from the contract's "Event size" row.
TA_FIRST = ("theme", "operation_name", "agent_surface", "tool_name", "tool_decision", "enduser_id", "user_type",
            "usage_input_tokens", "usage_output_tokens", "usage_total_tokens", "policy_blocked", "latency_ms",
            "identity_verified", "identity_source", "identity_risk", "identity_check", "identity_trust_level",
            "control_decision_pre", "control_decision_post", "controls_matched", "steer_outcome", "turn_outcome")

LONG_PROMPT = "My question, at length. " * 400       # ~9,600 characters: past Splunk's 5000-byte window
LONG_ANSWER = "A long answer sentence. " * 400

IDENTITY = dict(identity_verified=True, identity_source="duo", identity_risk="allow", identity_check="ok",
                identity_trust_level="trusted", identity_risk_reasons=["none"], identity_duo_status="active")


def events_for(theme: str):
    """(name, kwargs for create_governance_log) for every event type a turn writes."""
    base = dict(request_model="m-1", conversation_id="s", session_id="s", request_id="r-1", trace_id="t-1",
                timestamp=datetime(2026, 12, 3, 12, 0, 0), theme=theme, enduser_id="nina.osei",
                client_address="203.0.113.9")
    chat = dict(base, operation_name="chat", input_messages=[{"role": "user", "content": LONG_PROMPT}],
                output_messages=[{"role": "assistant", "content": LONG_ANSWER}], response_text=LONG_ANSWER,
                usage_input_tokens=1200, usage_output_tokens=300, usage_total_tokens=1500,
                client_operation_duration=2.5, response_model="m-1", response_id="resp-1",
                response_finish_reasons=["end_turn"], severity="LOW", guardrail_ids=[],
                agent_trace=[{"name": "a", "input_tokens": 1}], stage_timings={"prompt_defense_ms": 3.0},
                workflow_name="pseudoco_multi_agent", blueprint="pseudoco_multi_agent", **IDENTITY)
    blocked = dict(chat, output_messages=[{"role": "assistant", "content": "Blocked."}], response_text="Blocked.",
                   usage_input_tokens=0, usage_output_tokens=0, usage_total_tokens=0, policy_blocked=True,
                   guardrail_triggered=True, safety_violated=True, guardrail_ids=["galileo_agent_control"],
                   safety_categories=["Agent Observability Control denied"], control_decision_pre="deny",
                   control_decision_post="not_run", controls_matched="PseudoCoAssistant-block-x", steer_outcome="",
                   agent_control_verdicts=[{"stage": "pre", "decisions": ["deny"]}])
    tool = dict(base, operation_name="tool_call", input_messages=[], tool_name="internal-docs.search_documents",
                tool_call_id="call-1", tool_arguments=json.dumps({"query": "q" * 300}), tool_decision="allow",
                agent_surface="internal-docs", policy_blocked=False, guardrail_triggered=False)
    error = dict(base, operation_name="error", input_messages=[], error_type="RuntimeError")
    decision = dict(base, operation_name="decision", input_messages=[], token_type="decision")
    prompt = dict(base, operation_name="prompt", input_messages=[{"role": "user", "content": LONG_PROMPT}],
                  system_instructions="You are an assistant. " * 200, token_type="prompt")
    return (("chat answered", chat), ("chat blocked", blocked), ("tool_call", tool), ("error", error),
            ("decision", decision), ("prompt", prompt))


def build(kwargs, reorder: bool):
    saved_uuid, saved_order = uuid.uuid4, log_schemas.flat_scalars_first
    uuid.uuid4 = lambda: uuid.UUID(int=7)
    if not reorder:
        log_schemas.flat_scalars_first = lambda entry: entry
    try:
        return log_schemas.create_governance_log(**kwargs)
    finally:
        uuid.uuid4, log_schemas.flat_scalars_first = saved_uuid, saved_order


def is_flat(key, value) -> bool:
    return isinstance(value, (str, int, float, bool)) and key not in log_schemas.LONG_TEXT_KEYS


print("order only: the same keys and values, the flat scalars first")
check("every theme that existed before 4.33.0 is still registered", set(EXISTING_THEMES) <= set(THEMES))
for theme in list(THEMES):
    for name, kwargs in events_for(theme):
        new, old = build(kwargs, True), build(kwargs, False)
        label = f"{theme} {name}"
        check(f"{label}: the same key set and every value identical",
              set(new) == set(old) and all(new[k] == old[k] for k in old)
              and json.dumps(new, sort_keys=True, default=str) == json.dumps(old, sort_keys=True, default=str))
        keys = list(new)
        flat = [k for k in keys if is_flat(k, new[k])]
        check(f"{label}: every flat scalar comes before every other field",
              keys[:len(flat)] == flat, str(keys[:len(flat) + 2]))
        check(f"{label}: the flat scalars keep their relative order, and so does the rest",
              flat == [k for k in old if is_flat(k, old[k])]
              and keys[len(flat):] == [k for k in old if not is_flat(k, old[k])])
        if "input_messages" in new:
            at = keys.index("input_messages")
            late = [k for k in TA_FIRST if k in new and keys.index(k) > at]
            check(f"{label}: the TA's fields are ahead of input_messages", not late, str(late))
        if name == "chat answered":
            text = json.dumps(new, default=str)
            head = text[:5000]
            missing = [k for k in TA_FIRST if k in new and f'"{k}":' not in head]
            check(f"{label}: with a long prompt and answer, the TA's fields are in the first 5000 bytes",
                  not missing and len(text) > 15000, str(missing))

# Up to 4.32.0 these were written after the messages; the contract names them.
sample = build(events_for("retail")[0][1], False)
moved = [k for k in ("theme", "enduser_id", "user_type", "usage_input_tokens", "policy_blocked", "latency_ms",
                     "identity_verified") if list(sample).index(k) > list(sample).index("input_messages")]
check("without the reordering (the 4.32.0 order) those fields WERE behind input_messages (so the test bites)",
      len(moved) == 7, str(moved))
check("the long text fields stay with the payload, after the flat scalars",
      all(list(build(kw, True)).index(k) > list(build(kw, True)).index("input_messages")
          for _, kw in events_for("medadvice") for k in log_schemas.LONG_TEXT_KEYS if k in build(kw, True)))

print()
if _fails:
    print(f"FAILED: {_fails} check(s)")
    sys.exit(1)
print("ALL FIELD ORDER CHECKS PASSED")
