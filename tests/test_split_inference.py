"""Regression tests for Module 11: payload-free split-inference planner."""

from __future__ import annotations

from frostgate.ingress.split_inference import build_split_plan

_MESSAGES = [
    {"role": "system", "content": "policy"},
    {"role": "user", "content": "question"},
    {"role": "assistant", "content": "answer"},
    {"role": "user", "content": "follow-up"},
]


def test_disabled_without_two_approvals() -> None:
    result = build_split_plan(_MESSAGES)
    assert result["enabled"] is False
    assert result["plan"] is None


def test_strict_isolation_disables_plan() -> None:
    result = build_split_plan(_MESSAGES, strict_isolation=True, approved_providers=("a", "b"))
    assert result["enabled"] is False


def test_requires_two_distinct_providers() -> None:
    assert build_split_plan(_MESSAGES, approved_providers=("a", "a"))["enabled"] is False
    assert build_split_plan(_MESSAGES, approved_providers=("a",))["enabled"] is False


def test_requires_at_least_two_messages() -> None:
    result = build_split_plan([{"role": "user", "content": "x"}], approved_providers=("a", "b"))
    assert result["enabled"] is False


def test_plan_partitions_indices_without_payload() -> None:
    result = build_split_plan(_MESSAGES, approved_providers=("a", "b"))
    assert result["enabled"] is True
    plan = result["plan"]
    assert plan is not None
    assert plan["payload_included"] is False
    assert plan["network_requests"] is False
    providers = plan["providers"]
    assert providers[0]["message_indices"] + providers[1]["message_indices"] == list(
        range(len(_MESSAGES))
    )
    serialized = repr(result)
    assert "policy" not in serialized and "question" not in serialized


def test_invalid_message_role_is_disabled() -> None:
    bad = [{"role": "hacker"}, {"role": "user"}]
    assert build_split_plan(bad, approved_providers=("a", "b"))["enabled"] is False
