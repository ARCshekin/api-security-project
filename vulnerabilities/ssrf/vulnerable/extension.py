from __future__ import annotations

import urllib.error
import urllib.request
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/v1/labs/ssrf", tags=["ssrf-lab"])


class FetchRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Target URL to fetch")
    headers: dict[str, str] | None = Field(
        default=None, description="Optional extra headers forwarded to target"
    )


class FetchResponse(BaseModel):
    variant: str
    target_url: str
    status_code: int
    body: Any


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "variant": "vulnerable", "lab": "ssrf"}


@router.post("/fetch", response_model=FetchResponse)
def fetch_resource(payload: FetchRequest) -> FetchResponse:
    """Deliberately vulnerable SSRF endpoint without URL, host, IP, or redirect controls."""
    req = urllib.request.Request(payload.url, method="GET")
    if payload.headers:
        for k, v in payload.headers.items():
            req.add_header(k, v)

    try:
        with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310
            raw_body = resp.read(65536).decode("utf-8", errors="replace")
            return FetchResponse(
                variant="vulnerable",
                target_url=payload.url,
                status_code=resp.getcode(),
                body=raw_body,
            )
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else exc.reason
        raise HTTPException(status_code=502, detail=f"Upstream HTTP error ({exc.code}): {detail}") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch target URL: {exc}") from exc


def register(app: FastAPI) -> None:
    app.include_router(router)