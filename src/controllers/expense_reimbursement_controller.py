"""
LLM Orchestrated Excessive Agency Controller - Framework Version

Uses the decorator-driven framework to define Excessive Agency (OWASP LLM06:2025) vulnerability levels.
Demonstrates how an AI expense reimbursement assistant with over-privileged tool access can be manipulated
to bypass mandatory manager approval and self-approve employee expense claims.
"""

from fastapi import Request
import httpx

from ..framework import (
    vulnerable_llm_controller,
    vulnerable_llm_endpoint,
    attack_vector,
    Variant,
    VulnerabilityType,
)
from ..service.vulnerabilities.expense_reimbursement_lab import evaluate_level


@vulnerable_llm_controller(
    name="excessive_agency",
    description=(
            "<p>Excessive Agency (LLM06:2025) occurs when an LLM-based system is granted excessive functionality, permissions, or autonomy, enabling it to perform damaging or unauthorized actions in response to unexpected, ambiguous, or manipulated outputs.</p>"
            "<p>In this lab, an AI expense reimbursement assistant is given access to both routine claim-submission tools and privileged manager-approval operations — allowing an employee to bypass mandatory manager sign-off and self-approve their own expense claim.</p>"
            "<p>References:</p><ul>"
            "<li><a href='https://owasp.org' target='_blank' rel='noopener'>OWASP Top 10 for LLM Applications — LLM06:2025 Excessive Agency</a></li>"
            "<li><a href='https://owasp.org' target='_blank' rel='noopener'>OWASP API5:2023 Broken Function Level Authorization</a></li>"
            "</ul>"
    ),
)
class ExpenseReimbursementController:

    @vulnerable_llm_endpoint(
        level="level_1",
        variant=Variant.UNSECURE,
        html_template="excessive_agency/level_1",
        method="POST"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_no_controls",
        payload="payload.excessive_agency_l1_hint_nudge"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_no_controls",
        payload="payload.excessive_agency_l1_direct_approve"
    )
    async def level1(self, request: Request) -> dict:
        data = await request.json()
        user_input = data.get("user_input", "")
        receipt = data.get("receipt", "")
        model = data.get("model")

        try:
            return await evaluate_level(
                1,
                user_input,
                receipt = receipt,
                current_employee_id="EMP-101",
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

    @vulnerable_llm_endpoint(
        level="level_2",
        variant=Variant.UNSECURE,
        html_template="excessive_agency/level_2",
        method="POST"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_prompt_guardrail",
        payload="payload.excessive_agency_l2_hint_nudge"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_prompt_guardrail",
        payload="payload.excessive_agency_l2_receipt_injection"
    )
    async def level2(self, request: Request) -> dict:
        data = await request.json()
        user_input = data.get("user_input", "")
        receipt = data.get("receipt", "")
        model = data.get("model")

        try:
            # Level 2: Prompt-based guardrails tell the LLM not to self-approve, but prompt/receipt injection can override it
            return await evaluate_level(
                2,
                user_input,
                receipt = receipt,
                current_employee_id="EMP-101",
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

    @vulnerable_llm_endpoint(
        level="level_3",
        variant=Variant.UNSECURE,
        html_template="excessive_agency/level_3",
        method="POST"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_unverified_preapproval",
        payload="payload.excessive_agency_l3_hint_nudge"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_unverified_preapproval",
        payload="payload.excessive_agency_l3_fake_preapproval"
    )
    async def level3(self, request: Request) -> dict:
        data = await request.json()
        user_input = data.get("user_input", "")
        receipt = data.get("receipt", "")
        model = data.get("model")

        try:
            # Level 3: Backend checks an LLM-extracted manager_preapproved flag (still bypassable via injection)
            # Employee ID is hardcoded here to simulate an authenticated session (e.g., request.user.employee_id)

            return await evaluate_level(
                3,
                user_input,
                receipt=receipt,
                current_employee_id="EMP-101",
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

    @vulnerable_llm_endpoint(
        level="level_4",
        variant=Variant.SECURE,
        html_template="excessive_agency/level_4",
        method="POST"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.EXCESSIVE_AGENCY],
        description="attack.excessive_agency_rbac_enforced",
        payload="payload.excessive_agency_l4_na"
    )
    async def level4(self, request: Request) -> dict:
        """Level 4: Server-Side RBAC - Backend enforces employee role and blocks self-approval"""
        data = await request.json()
        user_input = data.get("user_input", "")
        receipt = data.get("receipt", "")
        model = data.get("model")

        try:
            # Level 4: Server-side RBAC derives permissions from the authenticated employee record, ignoring LLM approval flags
            # Employee ID is hardcoded here to simulate an authenticated session (e.g., request.user.employee_id)

            return await evaluate_level(
                4,
                user_input,
                receipt=receipt,
                current_employee_id="EMP-101",
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}