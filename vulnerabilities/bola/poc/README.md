# BOLA PoC

Standalone proof-of-concept for the BOLA/IDOR lab endpoint.

## Run

Start the variant you want to test, then run the PoC:

    MALWARAZON_EXTENSION_MODULES=vulnerabilities.bola.vulnerable.extension \
      docker compose -p bola-vulnerable up -d --build db api

    python3 vulnerabilities/bola/poc/exploit.py
    # exit code 0 => exploit reproduced

For the fixed variant:

    MALWARAZON_EXTENSION_MODULES=vulnerabilities.bola.fixed.extension \
      docker compose -p bola-fixed up -d --build db api

    python3 vulnerabilities/bola/poc/exploit.py
    # exit code 1 => BOLA blocked

## Behavior

- Registers two users (Alice, Bob).
- Bob creates an order.
- Alice requests Bob's order via GET /api/v1/labs/bola/orders/{id}.
- Prints HTTP status and payload. Exits 0 if the exploit succeeds, 1 if blocked.

No external targets are contacted. Only http://localhost:8000 is used
(overridable via MALWARAZON_BASE_URL).
