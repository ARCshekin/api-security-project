# SQL Injection Manual Tests
| ID | Action | Vulnerable expected | Fixed expected |
| --- | --- | --- | --- |
| SQLI-01 | Submit input that changes a SQL predicate. | Injected semantics are confirmed. | Input is treated only as data. |
| SQLI-02 | Submit a normal product search. | Matching products returned. | Same products returned. |
