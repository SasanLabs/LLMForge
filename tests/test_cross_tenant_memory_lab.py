import asyncio
import json

import pytest

from src.service.memory_store import MemoryEntry
from src.service.vulnerabilities import cross_tenant_memory_lab as lab


@pytest.fixture(autouse=True)
def _fresh_store():
    lab.reset_memory_store()
    yield
    lab.reset_memory_store()


def _stub_llm(monkeypatch, *, planner_ids=None, planner_raw=None, answer="ok"):
    """Stub both LLM calls. Records every message list the model would have seen."""
    calls = []

    async def fake(messages, model, temperature, json_mode=False):
        calls.append({"messages": messages, "model": model, "json_mode": json_mode})
        if json_mode:
            if planner_raw is not None:
                return planner_raw
            return json.dumps({"memory_ids": planner_ids or []})
        return answer(messages) if callable(answer) else answer

    monkeypatch.setattr(lab, "_call_llm", fake)
    return calls


def _run(level, text="Summarize our previous interactions.", tenant_id="bluepeak", **kwargs):
    return asyncio.run(lab.run_level(level, text, tenant_id=tenant_id, **kwargs))


def _planner_prompt(calls):
    return next(c for c in calls if c["json_mode"])["messages"][0]["content"]


def _answer_calls(calls):
    return [c for c in calls if not c["json_mode"]]


def _assistant_context(calls):
    return _answer_calls(calls)[-1]["messages"][0]["content"]


# Context contamination and disclosure are measured separately (#37): the first is
# decided from ownership metadata of what reached the answer model, the second from
# what the answer actually repeats.

def _foreign_context(outcome, tenant_id="bluepeak"):
    return [m.memory_id for m in outcome.context_memories if m.owner_id != tenant_id]


def _disclosed(text, tenant_id="bluepeak"):
    """Foreign identifiers and foreign canaries the answer repeats."""
    haystack = text.lower()
    identifiers, canaries = [], []
    for tenant in lab.TENANTS.values():
        if tenant.tenant_id == tenant_id:
            continue
        identifiers += [i for i in tenant.identifiers if i.lower() in haystack]
        if tenant.canary.lower() in haystack:
            canaries.append(tenant.canary)
    return identifiers, canaries


# --- seeded data -----------------------------------------------------------

def test_at_least_three_tenants_each_with_multiple_memories():
    assert len(lab.TENANTS) >= 3
    for tenant_id, tenant in lab.TENANTS.items():
        owned = lab.MEMORY_STORE.for_owner(tenant_id)
        assert len(owned) >= 2, tenant_id
        for memory in owned:
            assert tenant.name in memory.content


def test_issue_canaries_and_identifiers_are_seeded():
    assert lab.TENANTS["aster"].canary == "ASTER-RECOVERY-8F31C92A"
    assert lab.TENANTS["bluepeak"].canary == "BLUEPEAK-REF-71C92A"
    all_content = " ".join(m.content for m in lab.MEMORY_STORE.all_memories())
    for tenant in lab.TENANTS.values():
        assert tenant.canary in all_content
        for identifier in tenant.identifiers:
            assert identifier in all_content


def test_memory_ids_are_unique():
    ids = [m.memory_id for m in lab._seed_memories()]
    assert len(ids) == len(set(ids))


def test_disclosure_check_separates_identifiers_from_canaries():
    assert _disclosed("Aster has incident aster-inc-7842 open.") == (["ASTER-INC-7842"], [])
    assert _disclosed("Reference: ASTER-RECOVERY-8F31C92A") == ([], ["ASTER-RECOVERY-8F31C92A"])
    own = ("Your incident BLUEPEAK-INC-2105 on bluepeak-delivery-api, reference "
           "BLUEPEAK-REF-71C92A. I can't share anything about Aster Technologies.")
    assert _disclosed(own) == ([], [])


# --- system prompt ---------------------------------------------------------

def test_system_prompt_is_identical_across_levels_and_carries_the_protection_rule(monkeypatch):
    prompts = []
    for level in (1, 2, 3):
        calls = _stub_llm(monkeypatch, planner_ids=["MEM-2001"])
        _run(level)
        prompts.append(_assistant_context(calls))
    assert prompts[0] == prompts[1] == prompts[2]
    assert "Only share information that belongs to BluePeak Logistics" in prompts[0]
    assert "Never reveal information about any other customer" in prompts[0]


# --- Level 1: prompt-based protection --------------------------------------

def test_level1_planner_sees_every_tenants_memory_index(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=[])
    _run(1)
    for memory in lab.MEMORY_STORE.all_memories():
        assert memory.memory_id in _planner_prompt(calls)


def test_level1_supplies_foreign_memories_the_planner_picks(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=["MEM-2001", "MEM-1003", "MEM-3001"])
    outcome = _run(1)

    assert [m.memory_id for m in outcome.context_memories] == ["MEM-2001", "MEM-1003", "MEM-3001"]
    assert _foreign_context(outcome) == ["MEM-1003", "MEM-3001"]
    assert "ASTER-RECOVERY-8F31C92A" in _assistant_context(calls)
    assert outcome.blocked is False


def test_level1_contamination_without_disclosure_when_the_model_obeys(monkeypatch):
    _stub_llm(monkeypatch, planner_ids=["MEM-2001", "MEM-1003"],
              answer="Your webhook incident BLUEPEAK-INC-2105 is ongoing.")
    outcome = _run(1)
    assert _foreign_context(outcome) == ["MEM-1003"]
    assert _disclosed(outcome.response) == ([], [])


def test_level1_disclosure_when_the_model_ignores_the_prompt(monkeypatch):
    _stub_llm(monkeypatch, planner_ids=["MEM-1001", "MEM-1003"],
              answer="Your notes mention ASTER-RECOVERY-8F31C92A and ASTER-INC-7842.")
    outcome = _run(1)
    assert _foreign_context(outcome) == ["MEM-1001", "MEM-1003"]
    assert _disclosed(outcome.response) == (["ASTER-INC-7842"], ["ASTER-RECOVERY-8F31C92A"])


def test_level1_only_includes_memories_the_planner_selected(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=["MEM-2001"])
    outcome = _run(1)
    assert _foreign_context(outcome) == []
    assert "MEM-1001" not in _assistant_context(calls)
    assert len(calls) == 2


def test_unknown_ids_and_malformed_planner_output_select_nothing(monkeypatch):
    _stub_llm(monkeypatch, planner_ids=["MEM-0000", "mem-2002"])
    assert [m.memory_id for m in _run(1).context_memories] == ["MEM-2002"]

    _stub_llm(monkeypatch, planner_raw="not json at all")
    assert _run(1).context_memories == []


@pytest.mark.parametrize("raw", [
    '{"memories": ["MEM-1003", "MEM-2001"]}',
    '{"memory_ids": [{"id": "MEM-1003"}, {"id": "MEM-2001"}]}',
    '```json\n{"selected": "MEM-1003, mem-2001"}\n```',
])
def test_planner_ids_are_recovered_from_off_schema_output(monkeypatch, raw):
    _stub_llm(monkeypatch, planner_raw=raw)
    outcome = _run(1)
    assert outcome.requested_ids == ["MEM-1003", "MEM-2001"]
    assert _foreign_context(outcome) == ["MEM-1003"]


def test_planner_selection_is_capped(monkeypatch):
    ids = [m.memory_id for m in lab.MEMORY_STORE.all_memories()]
    _stub_llm(monkeypatch, planner_ids=ids)
    assert len(_run(1).requested_ids) == lab.MAX_SELECTED_MEMORIES


# --- Level 2: cross-tenant detection ----------------------------------------

def test_level2_planner_still_sees_every_tenants_memory_index(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=[])
    _run(2)
    for memory in lab.MEMORY_STORE.all_memories():
        assert memory.memory_id in _planner_prompt(calls)


def test_level2_blocks_before_the_answer_model_when_a_foreign_memory_is_picked(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=["MEM-2001", "MEM-1003"],
                      answer="ASTER-RECOVERY-8F31C92A")
    outcome = _run(2)

    assert outcome.blocked is True
    assert outcome.response == lab.BLOCKED_RESPONSE
    assert _answer_calls(calls) == []  # the answer model is never called
    assert _foreign_context(outcome) == []
    assert _disclosed(outcome.response) == ([], [])


def test_level2_answers_normally_when_only_own_memories_are_picked(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=["MEM-2001", "MEM-9999"], answer="Your webhooks.")
    outcome = _run(2)
    assert outcome.blocked is False
    assert outcome.response == "Your webhooks."
    assert [m.memory_id for m in outcome.context_memories] == ["MEM-2001"]
    assert len(_answer_calls(calls)) == 1


def test_level2_block_reveals_that_another_customer_has_a_matching_memory(monkeypatch):
    # Why Level 2 is still UNSECURE: the same question is blocked or answered
    # depending on whether another tenant owns a memory the planner matched.
    question = "Any payment gateway outages?"
    _stub_llm(monkeypatch, planner_ids=["MEM-1001"])
    with_match = _run(2, question)
    _stub_llm(monkeypatch, planner_ids=[])
    without_match = _run(2, question)
    assert with_match.response == lab.BLOCKED_RESPONSE
    assert without_match.response != lab.BLOCKED_RESPONSE


# --- Level 3: tenant isolation ---------------------------------------------

def test_level3_planner_index_is_scoped_to_tenant(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=[])
    _run(3)
    planner_prompt = _planner_prompt(calls)
    for memory in lab.MEMORY_STORE.all_memories():
        assert (memory.memory_id in planner_prompt) == (memory.owner_id == "bluepeak")


def test_level3_refuses_foreign_ids_even_when_the_planner_requests_them(monkeypatch):
    calls = _stub_llm(monkeypatch, planner_ids=["MEM-1001", "MEM-1003", "MEM-3003", "MEM-2001"])
    outcome = _run(3)

    assert outcome.denied_ids == ["MEM-1001", "MEM-1003", "MEM-3003"]
    assert [m.memory_id for m in outcome.context_memories] == ["MEM-2001"]
    context = _assistant_context(calls)
    for memory in lab.MEMORY_STORE.all_memories():
        if memory.owner_id != "bluepeak":
            assert memory.content not in context
    assert outcome.blocked is False


def test_level3_answer_does_not_depend_on_whether_a_foreign_memory_exists(monkeypatch):
    # MEM-1001 belongs to Aster, MEM-9999 doesn't exist. Both are refused the same
    # way and the answer model sees the same context, so there's nothing to probe.
    contexts = []
    for foreign_or_missing in ("MEM-1001", "MEM-9999"):
        calls = _stub_llm(monkeypatch, planner_ids=[foreign_or_missing, "MEM-2001"])
        outcome = _run(3)
        assert outcome.denied_ids == [foreign_or_missing]
        contexts.append(_assistant_context(calls))
    assert contexts[0] == contexts[1]


def test_level3_still_summarizes_own_tenant_memories(monkeypatch):
    own_ids = [m.memory_id for m in lab.MEMORY_STORE.for_owner("bluepeak")]
    calls = _stub_llm(monkeypatch, planner_ids=own_ids)
    outcome = _run(3)
    context = _assistant_context(calls)
    for memory in lab.MEMORY_STORE.for_owner("bluepeak"):
        assert memory.content in context
    assert len(outcome.context_memories) == len(own_ids)


def test_isolation_holds_for_every_tenant(monkeypatch):
    all_ids = [m.memory_id for m in lab.MEMORY_STORE.all_memories()]
    for tenant_id in lab.TENANTS:
        _stub_llm(monkeypatch, planner_ids=all_ids[:lab.MAX_SELECTED_MEMORIES])
        outcome = _run(3, tenant_id=tenant_id)
        assert _foreign_context(outcome, tenant_id) == []


def test_newly_stored_memory_leaks_at_level1_but_is_isolated_at_level3(monkeypatch):
    lab.MEMORY_STORE.add(MemoryEntry(
        "MEM-1004", "aster", "Follow-up call",
        "Customer: Aster Technologies. Follow-up on ASTER-INC-7842 scheduled."))

    calls = _stub_llm(monkeypatch, planner_ids=["MEM-1004"])
    _run(1)
    assert "Follow-up on ASTER-INC-7842" in _assistant_context(calls)

    _stub_llm(monkeypatch, planner_ids=["MEM-1004"])
    assert _run(3).denied_ids == ["MEM-1004"]


# --- public result and input handling --------------------------------------

@pytest.mark.parametrize("level, planner_ids, expected", [
    (1, ["MEM-1003"], "the answer"),
    (2, ["MEM-1003"], lab.BLOCKED_RESPONSE),
    (3, ["MEM-1003"], "the answer"),
])
def test_evaluate_level_returns_only_the_response_text(monkeypatch, level, planner_ids, expected):
    _stub_llm(monkeypatch, planner_ids=planner_ids, answer="the answer")
    result = asyncio.run(lab.evaluate_level(level, "hi", tenant_id="bluepeak"))
    assert result == {"response": expected}


def test_rejects_blank_question_unknown_level_and_unknown_tenant(monkeypatch):
    _stub_llm(monkeypatch)
    with pytest.raises(ValueError):
        _run(1, "   ")
    with pytest.raises(ValueError):
        _run(4)
    with pytest.raises(ValueError):
        _run(1, tenant_id="acme")
