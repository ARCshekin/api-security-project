# SSRF Manual Tests
| ID | Action | Vulnerable expected | Fixed expected |
| --- | --- | --- | --- |
| SSRF-01 | Supply the isolated metadata URL. | Internal response is exposed. | Rejected before connection. |
| SSRF-02 | Supply loopback, private, link-local, and encoded addresses. | A prohibited target may respond. | All targets and redirects rejected. |
| SSRF-03 | Supply an explicitly allowed lab URL. | Resource returned. | Same resource returned. |
