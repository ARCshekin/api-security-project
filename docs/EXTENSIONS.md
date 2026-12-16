# Extension Contract

Each variant provides a module with a public registration function:

```python
from fastapi import APIRouter, FastAPI
router = APIRouter(prefix="/api/v1/labs/example", tags=["example lab"])

@router.get("/probe")
def probe():
    return {"variant": "example"}

def register(app: FastAPI) -> None:
    app.include_router(router)
```

Enable one variant with `MALWARAZON_EXTENSION_MODULES=vulnerabilities.example.vulnerable.extension`.

Vulnerable and fixed variants must expose identical contracts. Module tables need unique vulnerability-prefixed names. Extensions may use public core models and dependencies, but cannot edit the core or import another vulnerability.
