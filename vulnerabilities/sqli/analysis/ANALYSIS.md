# SQL Injection Analysis

## Classification

- OWASP Web Top 10 2021: A03 Injection
- CWE: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)
- OWASP API Security Top 10 (2023): no standalone injection category.
  The project mapping in `docs/OWASP_MAPPING.md` is API8:2023 Security
  Misconfiguration. That is the closest API-list bucket, not a claim that the
  bug is "only" a missing header or a debug flag. The precise classes are
  CWE-89 and A03:2021.
- CVSS 3.1 base score: 7.5 (High)
- CVSS 3.1 vector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- The score is for the confirmed read primitive. The endpoint is public
  (`PR:N`). Integrity was not demonstrated: the breakout sits inside a single
  `SELECT` literal, and this sink does not rely on stacked statements.

## Root cause

`vulnerabilities/sqli/vulnerable/extension.py` builds the statement by
concatenation and executes that string:

```python
prefix = _SELECT + "WHERE name LIKE '%"
suffix = "%' ORDER BY id"
rows = RawSQL(db).execute(prefix + search + suffix)
```

`RawSQL.execute` passes the string to SQLAlchemy `text()` with no bind
parameters. For `search=Keyboard` the database receives a normal predicate:

```sql
WHERE name LIKE '%Keyboard%'
```

For `search=%' OR 1=1 -- ` the quote closes the literal, `OR 1=1` makes the
predicate true, and `--` comments out the rest of the line:

```sql
WHERE name LIKE '%%' OR 1=1 -- %' ORDER BY id
```

The same breakout accepts `UNION SELECT`, so the response rows are no longer
only products. The core `GET /api/v1/products` handler is not involved. It
binds the fragment with SQLAlchemy `ilike` and stays safe (manual control
SQLI-00). The lab reintroduces the flaw on `/api/v1/labs/sqli/products`
because the core tree is immutable.

## Impact

- Confidentiality: an unauthenticated caller can change the query and read
  tables the application role can read. SQLI-04 returns `users.email` in
  `name` and `users.password_hash` in `description` (prefix `pbkdf2_sha256`).
  Those hashes are offline-cracking material for the demo account.
- Error oracle: a lone `'` is a syntax error. The handler returns HTTP 500
  and the driver message, which echoes the statement and the database error.
- Boolean oracle: SQLI-01 returns the whole catalog; SQLI-05 returns nothing.
  That difference is enough even if error text were hidden.
- Integrity: not shown. A second statement after `;` is not the confirmed
  path. PostgreSQL also rejects data-modifying SQL in this `WHERE` position
  unless the attacker can turn the whole statement into a writable CTE, which
  this quoted breakout does not do.
- Availability: `pg_sleep` in the injected boolean expression is a plausible
  denial of service (SQLI-07). It is not part of the automated oracle.

## Remediation

`vulnerabilities/sqli/fixed/extension.py` keeps the same route, query
parameter, and response schema, and binds the fragment:

```python
statement = text(_SELECT + "WHERE name LIKE :pattern ESCAPE '\\' ORDER BY id")
rows = db.execute(statement, {"pattern": _like_pattern(search)})
```

`_like_pattern` escapes `\`, `%`, and `_` before wrapping the value in `%`
wildcards. The database still does a substring match, but the value cannot
close the quote or add `OR` / `UNION`. A quote is a character to search for,
not syntax, so SQLI-03 stays HTTP 200.

The check belongs in the query (bound parameter), not in a blocklist of words
such as `UNION` or `--`. Blocklists miss encoding and still fail open.

## Retest

`make test-sqli` runs the same suite on both variants.

- Vulnerable: tautology returns the three products, the quote is HTTP 500,
  UNION returns `demo@example.com` and the password hash, normal search still
  returns the keyboard.
- Fixed: tautology, quote, unmatched text, and UNION return an empty list
  with HTTP 200; normal and empty searches still return the catalog.
- `poc/exploit.py` exits 0 on the vulnerable variant and 1 on the fixed one.

## Difficulties

1. The core catalog search is already parameterized and cannot be edited.
   The lab is a second route with the same idea (name fragment in, products
   out). The storefront box does not hit it.

2. The shared Semgrep rule only matches three call shapes
   (`execute(a + b)`, `execute(f"...")`, `execute(a % b)`). Building the
   string on a previous line, or wrapping it in `text(f"...")`, is the same
   bug and is invisible to that rule. The vulnerable call keeps the `+`
   inside `execute(...)` so the existing rule can see this instance. The
   misses are documented in `TOOL_COMPARISON.md`.

3. `make zap` and the CI ZAP job start Compose without
   `MALWARAZON_EXTENSION_MODULES`, so this path is not in the scanned
   document. FastAPI also emits `"servers": []` unless something sets them,
   and ZAP then aborts with `NoUrlsException` (already reported for the BOLA
   lab). The extension sets `app.servers` when it is loaded. The shared
   workflow is outside this directory and was not changed.

4. PostgreSQL rejects a `UNION` whose branches do not share a type. `price`
   is numeric, so the visible `SELECT` casts it to text and the proof uses
   the text literal `'0'` in that column.

5. psycopg uses `%` as its placeholder. A raw `cursor.execute` of a `LIKE`
   pattern can break before PostgreSQL runs. SQLAlchemy `text()` doubles
   `%` for that driver and the database still sees a single wildcard, so
   the sink goes through `text()` rather than the DB-API cursor.

6. The shared BOLA rule `malwarazon-object-lookup-review` is any two-argument
   `.get(...)`. A `dict.get(key, default)` in the proof would be a new false
   positive. The proof uses key membership instead.

## Conclusion

- The defect is data flow into a SQL string. Unlike BOLA, a syntactic SAST
  rule can catch it when the concatenation is visible at the sink, and a
  DAST scanner can catch it when it actually sends `'` to a deployed route
  and reads the error or the changed body.
- The default ZAP job still misses it, for deployment and OpenAPI reasons,
  not because SQL injection is invisible to ZAP.
- The fix is a bound parameter plus wildcard escaping. It is local to this
  extension, keeps the contract, and is what `make test-sqli` rechecks.
