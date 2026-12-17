from __future__ import annotations

import os
import httpx
import pytest

BASE_URL = os.getenv("MALWARAZON_BASE_URL", "http://localhost:8000").rstrip("/")
EXPECT_VULNERABLE = os.getenv("SSRF_EXPECT_VULNERABLE", "1") == "1"
METADATA_URL = os.getenv(
    "SSRF_METADATA_URL",
    "http://internal-metadata:8080/latest/meta-data/instance-id",
)
ALLOWED_LAB_URL = os.getenv("SSRF_ALLOWED_URL", "http://localhost:8000/health")


def test_lab_health_endpoint() -> None:
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(f"{BASE_URL}/api/v1/labs/ssrf/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["lab"] == "ssrf"
    assert data["variant"] == ("vulnerable" if EXPECT_VULNERABLE else "fixed")


def test_internal_metadata_ssrf_behavior() -> None:
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(
            f"{BASE_URL}/api/v1/labs/ssrf/fetch",
            json={"url": METADATA_URL},
        )

    if EXPECT_VULNERABLE:
        assert resp.status_code == 200
        body = str(resp.json().get("body", ""))
        assert "lab-instance-7f3a" in body
    else:
        assert resp.status_code in {400, 403}


def test_blocked_targets_and_schemes() -> None:
    blocked_urls = [
        "http://127.0.0.1:8000/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/admin",
        "file:///etc/passwd",
        "http://user:pass@example.com/test",
    ]
    with httpx.Client(timeout=10.0) as client:
        for url in blocked_urls:
            resp = client.post(
                f"{BASE_URL}/api/v1/labs/ssrf/fetch",
                json={"url": url},
            )
            if EXPECT_VULNERABLE:
                assert resp.status_code in {200, 502}
            else:
                assert resp.status_code in {400, 403}


def test_allowed_lab_url_works_in_both_variants() -> None:
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(
            f"{BASE_URL}/api/v1/labs/ssrf/fetch",
            json={"url": ALLOWED_LAB_URL},
        )

    if EXPECT_VULNERABLE:
        assert resp.status_code == 200
    else:
        # In fixed mode, if localhost is not in SSRF_ALLOWED_HOSTS, it is explicitly rejected with 403;
        # if configured in SSRF_ALLOWED_HOSTS, it succeeds with 200.
        assert resp.status_code in {200, 403}