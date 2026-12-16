# SQL Injection Tests

`make test-sqli` runs this suite twice against the Docker lab.

- `SQLI_EXPECT_VULNERABLE=1`: crafted input must change SQL semantics.
- `SQLI_EXPECT_VULNERABLE=0`: the same input must be data.
- A normal `Keyboard` search, an empty search, and an unknown fragment must
  behave the same on both variants.

The core catalog is checked only as a negative control. It is not the lab.
