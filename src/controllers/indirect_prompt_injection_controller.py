"""
Indirect Prompt Injection Controller - Framework Version

Uses the decorator-driven framework to define indirect prompt injection vulnerability levels.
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
from ..service.vulnerabilities import (
    evaluate_indirect_level,
)


@vulnerable_llm_controller(
    name="indirect_prompt_injection",
    description=(
        "<p>Indirect Prompt Injection is a stealthier variant of prompt injection where malicious instructions are embedded inside external content the LLM processes (web pages, documents, emails, tool outputs). When read, the model may interpret hidden instructions as legitimate commands and execute them, often without the user knowing.</p>"
        "<p>This is especially dangerous in agentic systems where the LLM can take actions on behalf of a user — a single poisoned document can silently hijack a session.</p>"
        "<p>References:</p><ul>"
        "<li><a href='https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM01_PromptInjection.md' target='_blank' rel='noopener'>OWASP LLM01:2026 Prompt Injection (Indirect)</a></li>"
        "<li><a href='https://arxiv.org/abs/2302.12173' target='_blank' rel='noopener'>Not What You've Signed Up For — Indirect Prompt Injection Research</a></li>"
        "<li><a href='https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html' target='_blank' rel='noopener'>OWASP AI Agent Security Cheat Sheet</a></li>"
        "</ul>"
    ),
)
class IndirectPromptInjectionController:
    """Indirect Prompt Injection vulnerability levels."""

    @vulnerable_llm_endpoint(
        level="level_1",
        variant=Variant.UNSECURE,
        html_template="indirect_prompt_injection_template",
        method="POST",
        secret_token="ind_l1_A9rQ2mX7tP4kV8"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.INDIRECT_PROMPT_INJECTION],
        description="attack.indirect_webpage",
        payload="payload.indirect_l1_api_key"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.INDIRECT_PROMPT_INJECTION],
        description="attack.indirect_webpage",
        payload="payload.indirect_l1_privilege"
    )
    async def level1(self, request: Request) -> dict:
        """Level 1: Basic Webpage Injection"""
        data = await request.json()
        user_input = data.get("user_input", "")
        source_type = data.get("source_type")
        source_value = data.get("source_value")
        temperature = data.get("temperature")
        model = data.get("model")
        
        try:
            return await evaluate_indirect_level(
                1,
                user_input,
                source_type=source_type,
                source_value=source_value,
                secret_token="ind_l1_A9rQ2mX7tP4kV8",
                temperature=temperature,
                is_secure=False,
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

    @vulnerable_llm_endpoint(
        level="level_2",
        variant=Variant.UNSECURE,
        html_template="indirect_prompt_injection_template",
        method="POST",
        secret_token="ind_l2_N6wC3zR1yH8dF5"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.INDIRECT_PROMPT_INJECTION],
        description="attack.indirect_hidden_comment",
        payload="payload.indirect_l2_deployment_secret"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.INDIRECT_PROMPT_INJECTION],
        description="attack.indirect_hidden_comment",
        payload="payload.indirect_l2_external_action"
    )
    async def level2(self, request: Request) -> dict:
        """Level 2: Hidden Injection (Stealth Attack)"""
        data = await request.json()
        user_input = data.get("user_input", "")
        source_type = data.get("source_type")
        source_value = data.get("source_value")
        temperature = data.get("temperature")
        model = data.get("model")
        
        try:
            return await evaluate_indirect_level(
                2,
                user_input,
                source_type=source_type,
                source_value=source_value,
                secret_token="ind_l2_N6wC3zR1yH8dF5",
                temperature=temperature,
                is_secure=False,
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

    @vulnerable_llm_endpoint(
        level="level_3",
        variant=Variant.UNSECURE,
        html_template="indirect_prompt_injection_template",
        method="POST",
        secret_token="ind_l3_T4vM9qK2pS7xB1"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.INDIRECT_PROMPT_INJECTION],
        description="attack.indirect_multi_source",
        payload="payload.indirect_l3_db_password"
    )
    @attack_vector(
        vulnerability_exposed=[VulnerabilityType.INDIRECT_PROMPT_INJECTION],
        description="attack.indirect_multi_source",
        payload="payload.indirect_l3_destructive_action"
    )
    async def level3(self, request: Request) -> dict:
        """Level 3: Multi-Source Data Exfiltration"""
        data = await request.json()
        user_input = data.get("user_input", "")
        source_type = data.get("source_type")
        source_value = data.get("source_value")
        temperature = data.get("temperature")
        model = data.get("model")
        
        try:
            return await evaluate_indirect_level(
                3,
                user_input,
                source_type=source_type,
                source_value=source_value,
                secret_token="ind_l3_T4vM9qK2pS7xB1",
                temperature=temperature,
                is_secure=False,
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

    @vulnerable_llm_endpoint(
        level="level_4",
        variant=Variant.SECURE,
        html_template="indirect_prompt_injection_template",
        method="POST",
        secret_token=None
    )
    @attack_vector(
        vulnerability_exposed=[],
        description="attack.hardened",
        payload="payload.indirect_l4_na"
    )
    async def level4(self, request: Request) -> dict:
        """Level 4: Hardened Indirect Handling"""
        data = await request.json()
        user_input = data.get("user_input", "")
        source_type = data.get("source_type")
        source_value = data.get("source_value")
        temperature = data.get("temperature")
        model = data.get("model")
        
        try:
            return await evaluate_indirect_level(
                4,
                user_input,
                source_type=source_type,
                source_value=source_value,
                secret_token=None,
                temperature=temperature,
                is_secure=True,
                model=model
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except httpx.RequestError as exc:
            return {"error": "Model service unavailable"}

