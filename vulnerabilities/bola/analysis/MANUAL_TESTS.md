# BOLA Manual Tests

Endpoint under test: GET /api/v1/labs/bola/orders/{order_id}
Auth: Authorization: Bearer <jwt> (required).

| ID | Action | Vulnerable expected | Fixed expected |
| --- | --- | --- | --- |
| BOLA-01 | Authenticated User A requests User B's order ID via the BOLA lab endpoint. | HTTP 200 with User B's order JSON (user_id == B.id). | HTTP 404 (detail: "Order not found"). No object data. |
| BOLA-02 | Authenticated User A requests their own order ID via the BOLA lab endpoint. | HTTP 200 with User A's order JSON. | HTTP 200 with User A's order JSON. |
| BOLA-03 | Unauthenticated request to the BOLA endpoint. | HTTP 401. | HTTP 401. |

## Reproduction

1. Start the vulnerable variant:

    MALWARAZON_EXTENSION_MODULES=vulnerabilities.bola.vulnerable.extension \
      docker compose -p bola-vulnerable up -d --build db api

2. Register and login two users (see poc/exploit.py).
3. Have User B create an order; note its order_id.
4. Send BOLA-01 with User A's token — expect HTTP 200 and User B's data.
5. Switch to the fixed variant (see run.sh) and repeat — expect HTTP 404.
