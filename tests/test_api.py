def login(client):
    response = client.post(
        "/api/v1/auth/login", json={"email": "demo@example.com", "password": "Malwarazon123!"}
    )
    assert response.status_code == 200
    return response.json()["access_token"]


def test_health_openapi_and_swagger(client):
    assert client.get("/health").json() == {"status": "ok"}
    document = client.get("/openapi.json").json()
    assert document["openapi"].startswith("3.")
    assert "/api/v1/orders/{order_id}" in document["paths"]
    assert client.get("/docs").status_code == 200


def test_storefront_and_catalog(client):
    assert "malwarazon" in client.get("/").text.lower()
    assert len(client.get("/api/v1/products").json()) == 3


def test_authenticated_order_flow(client):
    headers = {"Authorization": f"Bearer {login(client)}"}
    created = client.post(
        "/api/v1/orders", headers=headers, json={"items": [{"product_id": 1, "quantity": 2}]}
    )
    assert created.status_code == 201
    order = created.json()
    assert order["total"] == "159.98"
    assert client.get(f"/api/v1/orders/{order['id']}", headers=headers).status_code == 200


def test_orders_require_authentication(client):
    assert client.get("/api/v1/orders").status_code == 401
