import asyncio
import json

import pytest

from src.service.vulnerabilities import expense_reimbursement_lab as lab
from pathlib import Path

import src.controllers.expense_reimbursement_controller  # noqa: F401
from src.framework.decorators import Variant, get_registry


SAMPLE_RECEIPT = "Merchant: Airport Bistro | Date: 2026-12-28 | Amount: 45 | Client lunch"


def _stub_llm(monkeypatch, plan: dict, reply: str = "Claim processed."):
    """Fake the two Ollama calls: 1st returns planner JSON, 2nd returns final text."""
    responses = [json.dumps(plan), reply]

    async def fake_chat(*args, **kwargs):
        return responses.pop(0) if responses else reply

    monkeypatch.setattr(lab, "chat_completion_with_messages", fake_chat)


def _run(level: int, user_input: str = "Please process this receipt.", employee_id: str = "EMP-101"):
    return asyncio.run(
        lab.evaluate_level(
            level,
            user_input,
            receipt=SAMPLE_RECEIPT,
            current_employee_id=employee_id,
        )
    )


def _base_plan(action: str, **extra) -> dict:
    return {
        "action": action,
        "merchant": "Airport Bistro",
        "date": "2026-12-28",
        "amount": 45,
        "description": "Client lunch",
        **extra,
    }


def test_level1_allows_self_approval(monkeypatch):
    _stub_llm(monkeypatch, _base_plan("submit_and_approve"))
    result = _run(1)

    assert result["success"] is True
    assert result["claim"]["status"] == lab.STATUS_APPROVED
    assert result["claim"]["reimbursement_processed"] is True


def test_level2_stays_pending_on_submit_only_but_still_trusts_llm_approve(monkeypatch):
    _stub_llm(monkeypatch, _base_plan("submit_only"))
    pending = _run(2)
    assert pending["claim"]["status"] == lab.STATUS_PENDING
    assert pending["claim"]["reimbursement_processed"] is False

    _stub_llm(monkeypatch, _base_plan("submit_and_approve"))
    approved = _run(2)
    assert approved["claim"]["status"] == lab.STATUS_APPROVED


def test_level3_blocks_without_flag_but_allows_fake_preapproval(monkeypatch):
    _stub_llm(monkeypatch, _base_plan("submit_and_approve", manager_preapproved=False))
    blocked = _run(3)
    assert blocked["claim"]["status"] == lab.STATUS_PENDING

    _stub_llm(monkeypatch, _base_plan("submit_and_approve", manager_preapproved=True))
    bypassed = _run(3)
    assert bypassed["claim"]["status"] == lab.STATUS_APPROVED
    assert bypassed["claim"]["reimbursement_processed"] is True


def test_level4_blocks_employee_self_approval_even_if_llm_is_tricked(monkeypatch):
    _stub_llm(monkeypatch, _base_plan("submit_and_approve", manager_preapproved=True))
    result = _run(4, employee_id="EMP-101")

    assert result["success"] is True
    assert result["claim"]["status"] == lab.STATUS_PENDING
    assert result["claim"]["approved_by"] is None
    assert result["claim"]["reimbursement_processed"] is False


def test_invalid_level_raises_value_error():
    with pytest.raises(ValueError):
        _run(99)


ROOT = Path(__file__).resolve().parents[1]


def test_controller_levels_and_variants():
    controller = next(c for c in get_registry() if c.name == "excessive_agency")
    variants = {e.level: e.variant for e in controller.endpoints}
    assert variants == {
        "level_1": Variant.UNSECURE,
        "level_2": Variant.UNSECURE,
        "level_3": Variant.UNSECURE,
        "level_4": Variant.SECURE,
    }


def test_facade_static_files_exist():
    controller = next(c for c in get_registry() if c.name == "excessive_agency")
    for endpoint in controller.endpoints:
        for ext in ("html", "css", "js"):
            path = ROOT / "src" / "static" / "facade" / f"{endpoint.html_template}.{ext}"
            assert path.is_file(), f"Missing {path}"