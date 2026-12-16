# BOLA Manual Tests
| ID | Action | Vulnerable expected | Fixed expected |
| --- | --- | --- | --- |
| BOLA-01 | User A requests User B's object ID. | User B's object is returned. | 404 or 403; no object data. |
| BOLA-02 | User A requests their own object. | Object returned. | Object returned. |
