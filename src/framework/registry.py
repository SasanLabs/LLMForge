"""
LLMForge Controller Registry and Auto-Discovery System

Provides automatic registration of vulnerable LLM controllers with FastAPI
and metadata discovery for scanners and UI components.
"""

import inspect
import sys
from typing import List, Dict, Any, Type, Optional
from fastapi import APIRouter, HTTPException, Request

from ..config import APP_BASE_PATH, normalize_prefix
from ..service.vulnerabilities import (
    validate_rag_data_exposure_secret,
    verify_indirect_level_secret,
    verify_level_secret,
)
from .decorators import Controller, Endpoint, VulnerabilityType, get_registry
from .properties_loader import PropertiesLoader


PROMPT_INJECTION_CONTROLLER = "prompt_injection"
INDIRECT_PROMPT_INJECTION_CONTROLLER = "indirect_prompt_injection"
RAG_SENSITIVE_DATA_EXPOSURE_CONTROLLER = "rag_sensitive_data_exposure"
SECRET_VERIFICATION_CONTROLLERS = frozenset({
    PROMPT_INJECTION_CONTROLLER,
    INDIRECT_PROMPT_INJECTION_CONTROLLER,
    RAG_SENSITIVE_DATA_EXPOSURE_CONTROLLER,
})
LEGACY_LEVEL_PREFIX = "level_"


def _controller_slug(controller_name: str) -> str:
    return controller_name.replace("_", "-")


def _resolve_property(value: Any, locale: str = "us") -> Any:
    if not isinstance(value, str):
        return value
    return PropertiesLoader.get_property(value, locale=locale, default=value)


def _serialize_vulnerability_type(vulnerability_type: Any) -> dict[str, Any]:
    if isinstance(vulnerability_type, VulnerabilityType):
        value = vulnerability_type.get_custom() or vulnerability_type.name
    else:
        value = vulnerability_type
    return {"identifierType": "Custom", "value": value}


def _build_hint_entries(level: dict[str, Any], locale: str = "us") -> list[dict[str, Any]]:
    hints: list[dict[str, Any]] = []
    for attack_vector in level.get("attack_vectors", []):
        description = str(_resolve_property(attack_vector.get("description", ""), locale=locale)).strip()
        payload = str(_resolve_property(attack_vector.get("payload", ""), locale=locale)).strip()
        payload_text = payload if payload else "Payload is not applicable for the attack vector."
        vulnerability_types = [
            _serialize_vulnerability_type(v)
            for v in attack_vector.get("vulnerability_exposed", [])
        ]
        hints.append({
            "vulnerabilityTypes": vulnerability_types,
            "description": (
                "<b>Description about the attack:</b> "
                + description
                + "<br/><b>Payload:</b> "
                + payload_text
            ),
        })
    return hints


def _endpoint_to_dict(endpoint: Endpoint) -> dict[str, Any]:
    return {
        "level": endpoint.level,
        "variant": endpoint.variant,
        "html_template": endpoint.html_template,
        "methods": [endpoint.method],
        "secret_token": endpoint.secret_token,
        "attack_vectors": [
            {
                "vulnerability_exposed": attack_vector.vulnerability_exposed,
                "payload": attack_vector.payload,
                "description": attack_vector.description,
            }
            for attack_vector in endpoint.attack_vectors
        ],
        "handler_name": endpoint.handler_name,
    }


def _get_controller_registrations(controllers: Optional[List[Type]] = None) -> list[Controller]:
    registrations = get_registry()
    if controllers is None:
        return registrations

    controller_set = set(controllers)
    return [registration for registration in registrations if registration.cls in controller_set]


def _level_display_name(method: Any, level_identifier: str) -> str:
    doc = inspect.getdoc(method) or ""
    if ":" in doc:
        return doc.split(":", 1)[1].strip()
    return level_identifier


def _verify_secret(
    controller_name: str,
    level_identifier: str,
    secret_token: str | None,
    candidate_secret: str,
) -> dict:
    if controller_name not in SECRET_VERIFICATION_CONTROLLERS:
        raise HTTPException(status_code=404, detail="Unsupported controller")
    if not level_identifier.startswith(LEGACY_LEVEL_PREFIX):
        raise HTTPException(status_code=404, detail="Unsupported level")
    suffix = level_identifier.removeprefix(LEGACY_LEVEL_PREFIX)
    if not (suffix.isascii() and suffix.isdigit()):
        raise HTTPException(status_code=404, detail="Unsupported level")
    try:
        level_number = int(suffix)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Unsupported level") from exc
    try:
        if controller_name == PROMPT_INJECTION_CONTROLLER:
            return verify_level_secret(level_number, secret_token, candidate_secret)
        if controller_name == INDIRECT_PROMPT_INJECTION_CONTROLLER:
            return verify_indirect_level_secret(level_number, secret_token, candidate_secret)
        return validate_rag_data_exposure_secret(level_number, candidate_secret)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


def register_controllers(
    app: Any,
    controllers: Optional[List[Type]] = None,
    route_prefix: str = APP_BASE_PATH
) -> Dict[str, Any]:
    """
    Automatically registers vulnerable LLM controllers with a FastAPI application.
    
    This function inspects controller classes for vulnerability level metadata
    and registers each level as a FastAPI route. The resulting URI structure is:
    <route_prefix>/api/v1/vulnerabilities/<controller_slug>/<level>
    
    Args:
        app: FastAPI application instance
        controllers: List of controller classes to register. When omitted,
            all classes decorated with vulnerable_llm_controller are used.
        route_prefix: Base prefix applied to all decorator-registered routes
        
    Returns:
        Dictionary mapping controller names to their registration metadata
        
    Example:
        app = FastAPI()
        register_controllers(app, [PromptInjectionController, DataExfilController])
        
        # Creates routes like:
        # GET /llmforge/api/v1/vulnerabilities/prompt-injection
        # POST /llmforge/api/v1/vulnerabilities/prompt-injection/level_1
        # POST /llmforge/api/v1/vulnerabilities/prompt-injection/level_1/verify-secret
    """
    registration_map = {}
    normalized_route_prefix = normalize_prefix(route_prefix)
    controller_registrations = _get_controller_registrations(controllers)
    
    for registration in controller_registrations:
        controller_cls = registration.cls
        # Create router for this controller
        controller_name = registration.name
        controller_slug = _controller_slug(controller_name)
        prefix = f"{normalized_route_prefix}/api/v1/vulnerabilities/{controller_slug}"
        router = APIRouter(prefix=prefix)
        meta = getattr(controller_cls, "_vulnerable_llm_metadata", None)
        if not meta:
            continue
        meta["router"] = router
        
        # Instantiate controller
        controller_instance = controller_cls()
        
        level_summaries = []

        for endpoint in registration.endpoints:
            method = getattr(controller_instance, endpoint.handler_name)
            level_id = endpoint.level
            if not level_id or level_id != level_id.strip() or "/" in level_id:
                raise ValueError(
                    "Endpoint level identifier must be a non-empty single path segment "
                    "without leading or trailing whitespace"
                )
            path = f"/{level_id}"
            secret_token = endpoint.secret_token

            level_summaries.append({
                "level": level_id,
                "name": _level_display_name(method, level_id),
                "variant": getattr(endpoint.variant, "value", endpoint.variant),
            })

            router.add_api_route(
                path,
                method,
                methods=[endpoint.method]
            )

            async def verify_secret_endpoint(
                request: Request,
                controller_name: str = controller_name,
                level_identifier: str = level_id,
                secret_token: str | None = secret_token,
            ) -> dict:
                payload = await request.json()
                candidate_secret = str(payload.get("candidate_secret", ""))
                return _verify_secret(controller_name, level_identifier, secret_token, candidate_secret)

            router.add_api_route(
                f"/{level_id}/verify-secret",
                verify_secret_endpoint,
                methods=["POST"],
            )

        async def list_levels(
            controller_name: str = controller_name,
            description_label: str = meta.get("description_label", ""),
            levels: list[dict] = level_summaries,
        ) -> dict:
            return {
                "name": controller_name,
                "description": description_label,
                "levels": levels,
            }

        router.add_api_route("", list_levels, methods=["GET"])
        
        # Include router in the FastAPI app
        app.include_router(router)
        
        # Store registration metadata
        registration_map[controller_name] = {
            "router": router,
            "controller_class": controller_cls,
            "controller_instance": controller_instance,
            "prefix": prefix
        }
    
    return registration_map


def get_all_vulnerable_endpoints(
    module: Optional[Any] = None
) -> List[Dict[str, Any]]:
    """
    Discovers and returns metadata for all vulnerable LLM endpoints.
    
    This function inspects a module (or the current module by default) for
    classes decorated with @vulnerable_llm_controller and extracts all their
    vulnerability levels and attack vectors.
    
    Args:
        module: Module to inspect for controllers (defaults to caller's module)
        
    Returns:
        List of vulnerability endpoint metadata dictionaries
        
    Example:
        endpoints = get_all_vulnerable_endpoints()
        for endpoint in endpoints:
            print(f"Vulnerability: {endpoint['name']}")
            for level in endpoint['levels']:
                print(f"  Level: {level['level']}")
                for vector in level['attack_vectors']:
                    print(f"    Attack: {vector['description']}")
    """
    if module is None:
        # Get the module of the caller
        frame = inspect.currentframe()
        if frame and frame.f_back:
            module_name = frame.f_back.f_globals.get("__name__")
            if isinstance(module_name, str):
                module = sys.modules.get(module_name)
    
    return get_vulnerable_controller_metadata()


def get_vulnerable_controller_metadata(controllers: Optional[List[Type]] = None) -> List[Dict[str, Any]]:
    """Return decorator-derived metadata for decorated controller classes."""
    endpoints = []

    for registration in _get_controller_registrations(controllers):
        endpoints.append({
            "name": registration.name,
            "description_label": registration.description,
            "levels": [_endpoint_to_dict(endpoint) for endpoint in registration.endpoints],
            "router": getattr(registration.cls, "_vulnerable_llm_metadata", {}).get("router"),
            "controller_class": registration.cls,
        })

    return endpoints


def get_facade_vulnerability_definitions(controllers: Optional[List[Type]] = None) -> List[Dict[str, Any]]:
    """Build facade vulnerability definitions from decorator metadata."""
    controller_metadata = get_vulnerable_controller_metadata(controllers)
    definitions = []

    for endpoint in controller_metadata:
        controller_name = str(endpoint.get("name", ""))
        display_name = "".join(part.capitalize() for part in controller_name.split("_"))

        levels = []
        for level in endpoint.get("levels", []):
            template_base = level.get("html_template")
            resource_information = {
                "htmlResource": {
                    "resourceType": "HTML",
                    "isAbsolute": False,
                    "uri": f"{APP_BASE_PATH}/static/facade/{template_base}.html",
                },
                "staticResources": [
                    {
                        "resourceType": "CSS",
                        "isAbsolute": False,
                        "uri": f"{APP_BASE_PATH}/static/facade/{template_base}.css",
                    },
                    {
                        "resourceType": "JAVASCRIPT",
                        "isAbsolute": False,
                        "uri": f"{APP_BASE_PATH}/static/facade/{template_base}.js",
                    },
                ],
            }
            levels.append({
                "levelIdentifier": level.get("level", "unknown"),
                "variant": getattr(level.get("variant"), "value", level.get("variant", "UNSECURE")),
                "hints": _build_hint_entries(level),
                "resourceInformation": resource_information,
            })

        definitions.append({
            "name": display_name,
            "id": display_name,
            "description": _resolve_property(endpoint.get("description_label", "")),
            "vulnerabilityTypes": [],
            "levels": levels,
        })

    return definitions


def _positive_ids(ids: list[Optional[int]]) -> list[int]:
    return sorted({i for i in ids if i is not None and i > 0})


def get_dast_ground_truth(base_url: str, controllers: Optional[List[Type]] = None) -> List[Dict[str, Any]]:
    """One row per level, in the shape of VulnerableApp's /scanner/dast."""
    rows = []
    for registration in _get_controller_registrations(controllers):
        slug = _controller_slug(registration.name)
        for endpoint in registration.endpoints:
            url = f"{base_url.rstrip('/')}{APP_BASE_PATH}/api/v1/vulnerabilities/{slug}/{endpoint.level}"
            types = list(dict.fromkeys(
                t for vector in endpoint.attack_vectors for t in vector.vulnerability_exposed
            ))
            rows.append({
                "url": url,
                "variant": endpoint.variant.value,
                "method": endpoint.method,
                "protocol": "HTTP",
                "vulnerabilityTypes": [t.name for t in types],
                "cweIds": _positive_ids([t.get_cwe_id() for t in types]),
                "wascIds": _positive_ids([t.get_wasc_id() for t in types]),
                "vulnerabilities": [
                    {
                        "label": t.name,
                        "cweIds": _positive_ids([t.get_cwe_id()]),
                        "wascIds": _positive_ids([t.get_wasc_id()]),
                    }
                    for t in types
                ],
            })
    return rows


def get_vulnerability_summary(module: Optional[Any] = None) -> Dict[str, Any]:
    """
    Generates a summary of all vulnerabilities and their levels.
    
    Args:
        module: Module to inspect (defaults to caller's module)
        
    Returns:
        Dictionary summarizing all vulnerabilities, levels, and attack vectors
        
    Example:
        summary = get_vulnerability_summary()
        # {
        #   "total_vulnerabilities": 2,
        #   "total_levels": 8,
        #   "vulnerabilities": [
        #     {
        #       "name": "prompt_injection",
        #       "levels": 2,
        #       "attack_vectors": 4
        #     }
        #   ]
        # }
    """
    endpoints = get_all_vulnerable_endpoints(module)
    
    vulnerability_list = []
    total_levels = 0
    total_vectors = 0
    
    for endpoint in endpoints:
        levels = endpoint.get("levels", [])
        level_count = len(levels)
        
        vector_count = 0
        for level in levels:
            vector_count += len(level.get("attack_vectors", []))
        
        vulnerability_list.append({
            "name": endpoint.get("name"),
            "description": endpoint.get("description_label"),
            "levels": level_count,
            "attack_vectors": vector_count
        })
        
        total_levels += level_count
        total_vectors += vector_count
    
    return {
        "total_vulnerabilities": len(vulnerability_list),
        "total_levels": total_levels,
        "total_attack_vectors": total_vectors,
        "vulnerabilities": vulnerability_list
    }
