from fastapi import APIRouter, Request

from ..config import APP_BASE_PATH
from ..framework import get_dast_ground_truth, get_facade_vulnerability_definitions


router = APIRouter(prefix=APP_BASE_PATH, tags=["facade-compat"])


@router.get("/VulnerabilityDefinitions")
async def vulnerability_definitions() -> list[dict]:
    return get_facade_vulnerability_definitions()


@router.get("/scanner/dast")
async def scanner_dast(request: Request) -> list[dict]:
    return get_dast_ground_truth(str(request.base_url))
