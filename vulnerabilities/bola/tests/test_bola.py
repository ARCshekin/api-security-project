"""BOLA regression tests.

Run against the local Docker lab. Behavior depends on BOLA_EXPECT_VULNERABLE:
  - vulnerable variant (BOLA_EXPECT_VULNERABLE=1): cross-user access succeeds
  - fixed variant      (BOLA_EXPECT_VULNERABLE=0): cross-user access is blocked
Own-object access must work in both variants.
"""

import os
import uuid

import httpx
import pytest

BASE = os.getenv("MALWARAZON_BASE_URL", "http://localhost:8000")
EXPECT_VULNERABLE = os.getenv("BOLA_EXPECT_VULNERABLE", "0") == "1"
TIMEOUT = 15.0


def _register_and_login(client, email, password, display_name):
    r = client.post(
        f"{BASE}/api/v1/auth/register",
        json={"email": email, "password": password, "display_name": display_name},
    )
    assert r.status_code in (201, 409), r.text
    login = client.post(
        f"{BASE}/api/v1/auth/login", json={"email": email, "password": password}
    )
    login.raise_for_status()
    token = login.json()["access_token"]
    me = client.get(f"{BASE}/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    me.raise_for_status()
    return me.json()["id"], token


def _create_order(client, token, product_id=1, quantity=1):
    r = client.post(
        f"{BASE}/api/v1/orders",
        headers={"Authorization": f"Bearer {token}"},
        json={"items": [{"product_id": product_id, "quantity": quantity}]},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


@pytest.fixture
def client():
    with httpx.Client(timeout=TIMEOUT) as c:
        yield c


@pytest.fixture
def users(client):
    suffix = uuid.uuid4().hex[:10]
    alice_email = f"alice-bola-{suffix}@example.com"
    bob_email = f"bob-bola-{suffix}@example.com"
    alice_id, alice_token = _register_and_login(
        client, alice_email, "AlicePassword123!", "Alice"
    )
    bob_id, bob_token = _register_and_login(
        client, bob_email, "BobPassword123!!", "Bob"
    )
    return {
        "alice": {"id": alice_id, "token": alice_token, "email": alice_email},
        "bob": {"id": bob_id, "token": bob_token, "email": bob_email},
    }


def test_bola_cross_user_access(client, users):
    """BOLA-01: Alice tries to read Bob's order through the lab endpoint."""
    bob_order_id = _create_order(client, users["bob"]["token"])
    r = client.get(
        f"{BASE}/api/v1/labs/bola/orders/{bob_order_id}",
        headers={"Authorization": f"Bearer {users['alice']['token']}"},
    )
    if EXPECT_VULNERABLE:
        assert r.status_code == 200, (
            f"Expected BOLA exploit to succeed on vulnerable variant, got HTTP {r.status_code}"
        )
        payload = r.json()
        assert payload["user_id"] == users["bob"]["id"], (
            "Cross-user access returned unexpected owner"
        )
    else:
        assert r.status_code in (403, 404), (
            f"Expected BOLA to be blocked on fixed variant, got HTTP {r.status_code}"
        )


def test_bola_own_object_access(client, users):
    """BOLA-02: Alice reads her own order through the lab endpoint (both variants)."""
    alice_order_id = _create_order(client, users["alice"]["token"])
    r = client.get(
        f"{BASE}/api/v1/labs/bola/orders/{alice_order_id}",
        headers={"Authorization": f"Bearer {users['alice']['token']}"},
    )
    assert r.status_code == 200, r.text
    payload = r.json()
    assert payload["id"] == alice_order_id
    assert payload["user_id"] == users["alice"]["id"]
