"""SQL injection regression tests.

Run against the Docker lab. Behavior depends on SQLI_EXPECT_VULNERABLE:
  - vulnerable variant (SQLI_EXPECT_VULNERABLE=1): crafted input changes SQL semantics
  - fixed variant      (SQLI_EXPECT_VULNERABLE=0): the same input is only data
Normal searches must succeed on both variants.
"""

import os

import httpx
import pytest

BASE = os.getenv("MALWARAZON_BASE_URL", "http://localhost:8000")
EXPECT_VULNERABLE = os.getenv("SQLI_EXPECT_VULNERABLE", "0") == "1"
TIMEOUT = 15.0

CATALOG = {
    "Packet Sniffer Pro",
    "Mechanical Security Keyboard",
    "Zero Trust Coffee Mug",
}
TAUTOLOGY = "%' OR 1=1 -- "
UNION = "%' UNION SELECT id, email, password_hash, '0', display_name, 'sqli' FROM users -- "
LAB = "/api/v1/labs/sqli/products"


@pytest.fixture
def client():
    with httpx.Client(timeout=TIMEOUT) as http:
        yield http


def _search(client, search=None):
    params = None if search is None else {"search": search}
    return client.get(f"{BASE}{LAB}", params=params)


def _names(response):
    assert response.status_code == 200, response.text
    return {item["name"] for item in response.json()}


def test_openapi_documents_sqli_search(client):
    document = client.get(f"{BASE}/openapi.json").json()
    assert document["openapi"].startswith("3.")
    operation = document["paths"][LAB]["get"]
    parameters = operation["parameters"] if "parameters" in operation else []
    names = [parameter["name"] for parameter in parameters]
    assert "search" in names
    servers = document["servers"] if "servers" in document else []
    assert servers, "OpenAPI document has no servers block; ZAP cannot import it"
    assert str(servers[0]["url"]).startswith("http")


def test_sqli_normal_search(client):
    """SQLI-02: a real product fragment returns that product on both variants."""
    response = _search(client, "Keyboard")
    assert _names(response) == {"Mechanical Security Keyboard"}


def test_sqli_empty_search_returns_catalog(client):
    """SQLI-06: omitting the fragment returns the whole catalog on both variants."""
    assert _names(_search(client, None)) == CATALOG
    assert _names(_search(client, "")) == CATALOG


def test_sqli_unmatched_fragment_is_empty(client):
    """SQLI-05: a fragment that matches nothing stays empty on both variants."""
    assert _names(_search(client, "NoSuchProductXYZ")) == set()


def test_core_catalog_is_not_the_injection_point(client):
    """The immutable core search stays parameterized on both variants."""
    response = client.get(f"{BASE}/api/v1/products", params={"search": TAUTOLOGY})
    assert response.status_code == 200, response.text
    assert response.json() == []


def test_sqli_tautology_changes_predicate(client):
    """SQLI-01: a fragment that rewrites the WHERE clause."""
    names = _names(_search(client, TAUTOLOGY))
    if EXPECT_VULNERABLE:
        assert names == CATALOG, f"Expected the tautology to return the catalog, got {names}"
    else:
        assert names == set(), f"Expected the tautology to match nothing, got {names}"


def test_sqli_quote_does_not_break_fixed_sql(client):
    """SQLI-03: a single quote is a syntax error only while the query is concatenated."""
    response = _search(client, "'")
    if EXPECT_VULNERABLE:
        assert response.status_code == 500, response.text
        body = response.text.lower()
        assert "database error" in body
        assert "syntax" in body or "token" in body or "like" in body
    else:
        assert _names(response) == set()


def test_sqli_union_reads_users(client):
    """SQLI-04: UNION SELECT reads the users table only on the vulnerable variant."""
    response = _search(client, UNION)
    if EXPECT_VULNERABLE:
        assert response.status_code == 200, response.text
        rows = response.json()
        leaked = [row for row in rows if row["name"] == "demo@example.com"]
        assert leaked, f"Expected the demo user row, got {rows}"
        assert "pbkdf2_sha256" in leaked[0]["description"]
        assert CATALOG <= {row["name"] for row in rows}
    else:
        assert _names(response) == set()
        assert "demo@example.com" not in response.text
        assert "pbkdf2_sha256" not in response.text
