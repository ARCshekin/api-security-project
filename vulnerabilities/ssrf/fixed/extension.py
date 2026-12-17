from __future__ import annotations

import ipaddress
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from fastapi import APIRouter, FastAPI, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/v1/labs/ssrf", tags=["ssrf-lab"])

DEFAULT_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "allowed-fixture"}
MAX_RESPONSE_BYTES = 32768
REQUEST_TIMEOUT_SECONDS = 3.0


def _get_allowed_hosts() -> set[str]:
    raw = os.getenv("SSRF_ALLOWED_HOSTS", "")
    if not raw.strip():
        return set(DEFAULT_ALLOWED_HOSTS)
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _is_forbidden_ip(addr_str: str) -> bool:
    ip = ipaddress.ip_address(addr_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(str(ip.ipv4_mapped))
    return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPException(status_code=400, detail="Redirects are blocked by SSRF policy")


def validate_and_resolve_url(raw_url: str, allowed_hosts: set[str]) -> tuple[urllib.parse.ParseResult, str]:
    parsed = urllib.parse.urlparse(raw_url.strip())

    if parsed.scheme.lower() not in {"http", "https"}:
        raise HTTPException(status_code=400, detail="Only http and https schemes are allowed")

    if not parsed.hostname:
        raise HTTPException(status_code=400, detail="Target URL must include a valid hostname")

    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Userinfo in URLs is not allowed")

    hostname = parsed.hostname.lower().rstrip(".")
    if hostname not in allowed_hosts:
        raise HTTPException(status_code=403, detail=f"Host '{hostname}' is not in the allowlist")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise HTTPException(status_code=400, detail="Unable to resolve target hostname") from exc

    if not addr_info:
        raise HTTPException(status_code=400, detail="No addresses resolved for target host")

    resolved_ips: list[str] = []
    for item in addr_info:
        ip_str = item[4][0]
        if _is_forbidden_ip(ip_str):
            raise HTTPException(
                status_code=403,
                detail=f"Resolved address '{ip_str}' is restricted by SSRF policy",
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    # Pin connection to the first validated IP while preserving Host header for SNI/virtual hosting
    pinned_ip = resolved_ips[0]
    netloc_ip = f"[{pinned_ip}]:{port}" if ":" in pinned_ip else f"{pinned_ip}:{port}"
    pinned_parsed = parsed._replace(netloc=netloc_ip)
    pinned_url = urllib.parse.urlunparse(pinned_parsed)
    return parsed, pinned_url


class FetchRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Target URL to fetch")
    headers: dict[str, str] | None = Field(
        default=None, description="Ignored or strictly restricted in fixed mode"
    )


class FetchResponse(BaseModel):
    variant: str
    target_url: str
    status_code: int
    body: Any


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "variant": "fixed", "lab": "ssrf"}


@router.post("/fetch", response_model=FetchResponse)
def fetch_resource(payload: FetchRequest) -> FetchResponse:
    """Remediated SSRF endpoint with allowlist, DNS/IP validation, IP pinning, and no redirects."""
    allowed_hosts = _get_allowed_hosts()
    original_parsed, pinned_url = validate_and_resolve_url(payload.url, allowed_hosts)

    req = urllib.request.Request(
        pinned_url,
        method="GET",
        headers={"Host": original_parsed.netloc, "User-Agent": "Malwarazon-SSRF-Fixed/1.0"},
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())

    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            raw_body = resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
            return FetchResponse(
                variant="fixed",
                target_url=payload.url,
                status_code=resp.getcode(),
                body=raw_body,
            )
    except HTTPException:
        raise
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Upstream HTTP error: {exc.code}") from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Outbound request failed: {exc}") from exc


def register(app: FastAPI) -> None:
    app.include_router(router)