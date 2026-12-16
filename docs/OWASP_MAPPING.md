# OWASP API Security Top 10 (2023) Mapping

| Lab | Primary mapping | Additional classification | Manual confirmation |
| --- | --- | --- | --- |
| BOLA/IDOR | API1:2023 Broken Object Level Authorization | CWE-639 | One authenticated user requests another user's object. |
| SSRF | API7:2023 Server Side Request Forgery | CWE-918 | A supplied URL targets the isolated metadata simulator and prohibited ranges. |
| SQL injection | API8:2023 Security Misconfiguration (project mapping) | CWE-89; OWASP Web A03:2021 Injection | Crafted input changes query semantics. |

SQL injection is not a standalone category in OWASP API Security Top 10 (2023). Reports must disclose that limitation. API8 is the closest project-level mapping; CWE-89 and OWASP Web A03:2021 are the precise classifications.
