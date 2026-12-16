# BOLA / IDOR Analysis

## Classification

- OWASP API Security Top 10 (2023): API1:2023 Broken Object Level Authorization
- CWE: CWE-639 (Authorization Bypass Through User-Controlled Key)
- CVSS 3.1 Base Score: 6.5 (Medium)
- CVSS 3.1 Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
- Note: this score reflects the read-only BOLA lab. If write operations were
  also exposed (e.g. order cancellation, refund), Integrity impact becomes H
  and the score rises to 8.1 (High).

## Root cause

The vulnerable handler in vulnerabilities/bola/vulnerable/extension.py looks up
an order purely by its primary key:

    order = db.get(Order, order_id)

It authenticates the caller (via get_current_user) but never checks that
order.user_id == current_user.id. Any authenticated user who knows or can
enumerate another user's order ID can read it. This is the textbook BOLA/IDOR
pattern.

The core GET /api/v1/orders/{order_id} already enforces ownership; the lab
deliberately reintroduces the flaw under /api/v1/labs/bola/... so it can be
tested in isolation.

## Impact

- Confidentiality: full read access to any user's order (PII: user_id, items,
  totals, timestamps).
- Potential abuse: order enumeration, customer behavior profiling, targeted
  phishing.
- The pattern generalizes to any object ID reachable by the API (invoices,
  carts, messages).
- The lab is read-only (C:H, I:N, A:N). Any authenticated user can trigger it
  without special privileges (PR:L).

## Remediation

Object-level authorization check on every request that addresses an object by
ID:

    query = (
        select(Order)
        .where(Order.id == order_id, Order.user_id == current_user.id)
        .options(selectinload(Order.items))
    )
    order = db.scalar(query)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")

Notes:

- Returning 404 (not 403) avoids leaking object existence.
- The check belongs in the data-access layer (query predicate), not only in
  business logic.
- Centralize the rule (e.g. require_owned_order(db, current_user, order_id)) to
  prevent regressions.

## Retest

make test-bola runs the same behavioral suite against both variants. Expected
outcome:

- vulnerable: cross-user read returns HTTP 200 (exploit reproduced),
- fixed: cross-user read returns HTTP 404 (exploit blocked),
- own-object read returns HTTP 200 in both variants.

## Difficulties faced

1. ZAP baseline scan fails before scanning. FastAPI emits openapi.json without
   a servers block, and ZAP's OpenAPI importer requires at least one server URL
   with a scheme. Both scripts/run_zap.sh and .github/workflows/security.yml
   therefore abort with NoUrlsException. For the BOLA analysis we worked around
   this by injecting servers manually into a copy of the spec; the shared
   scripts are outside our scope (immutable core, owned by the team lead).

2. Semgrep false-positive noise. The custom rule malwarazon-object-lookup-review
   fires on every db.get(Model, id) in the repo, including two safe locations
   (auth user lookup, public product catalog). Triaging each finding requires
   manual review.

3. Extension isolation constraint. The extension contract requires
   vulnerabilities/bola/{vulnerable,fixed}/extension.py with a register(app)
   hook and identical API contracts between variants. We had to design the
   fixed variant so it exposes exactly the same response shape (OrderResponse)
   while returning 404 for foreign objects.

4. Container console glitch on macOS. Combining several docker compose commands
   with stdout redirection in one shell line triggers "failed to get console:
   provided file is not a console". Workaround: separate the compose up, the
   PoC, and the compose down into distinct commands.

## Conclusion, contemplations, judgement

- BOLA is a logic error: it is not visible to SAST or DAST without extra
  configuration, and automated detection is unreliable.
- Manual testing is the primary detection method for authorization flaws.
  SAST (Semgrep) is a useful review cue but produces FP noise on shared code.
  DAST (ZAP) is not useful for BOLA unless configured for authenticated
  multi-session testing, which the current CI does not do.
- The remediation is small and local (one extra .where clause) but has high
  leverage: it converts a data-leak primitive into a 404. The check must be
  enforced at every object lookup, ideally via a shared dependency
  (require_owned_order) rather than per-handler boilerplate.
- The 404-not-403 choice is deliberate: it avoids confirming that the target
  object exists, which prevents enumeration and reduces the value of the BOLA
  bug class in general.
