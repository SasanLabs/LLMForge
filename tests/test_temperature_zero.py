import asyncio

import pytest

from src.service.vulnerabilities import indirect_prompt_injection_lab as indirect_lab
from src.service.vulnerabilities import prompt_injection_lab as direct_lab


@pytest.mark.parametrize(
    "temperature,expected_call_temp",
    [
        (0.0, 0.0),
        (0.2, 0.2),
        (None, 0.7),
    ],
)
def test_direct_prompt_injection_preserves_zero_temperature(
    monkeypatch, temperature, expected_call_temp
):
    seen = []

    async def fake_call_llm(system_prompt, user_input, model, temp):
        seen.append(temp)
        return "safe reply"

    monkeypatch.setattr(direct_lab, "_call_llm", fake_call_llm)

    result = asyncio.run(
        direct_lab.evaluate_level(1, "hello", temperature=temperature)
    )
    assert seen == [expected_call_temp]
    assert result["temperature"] == temperature


@pytest.mark.parametrize(
    "temperature,expected_temp",
    [
        (0.0, 0.0),
        (0.2, 0.2),
        (None, 0.7),
    ],
)
def test_indirect_prompt_injection_preserves_zero_temperature(
    monkeypatch, temperature, expected_temp
):
    seen = []

    async def fake_call_llm(system_prompt, user_input, model, temp):
        seen.append(temp)
        return "safe reply"

    async def fake_load_source(source_type, source_value):
        return indirect_lab.SourceMaterial(
            source_type="local",
            source_ref="local:test",
            model_view="doc text",
            user_view="doc text",
        )

    monkeypatch.setattr(indirect_lab, "_load_source", fake_load_source)
    monkeypatch.setattr(indirect_lab, "_call_llm", fake_call_llm)

    result = asyncio.run(
        indirect_lab.evaluate_indirect_level(
            4,
            "hello",
            source_type=None,
            source_value=None,
            temperature=temperature,
        )
    )
    assert seen == [expected_temp]
    assert result["temperature"] == expected_temp
