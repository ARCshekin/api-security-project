"""Deliberately vulnerable SQL injection extension.

The lab search concatenates the caller's fragment into a SQL statement.
The core catalog (GET /api/v1/products) stays parameterized; this endpoint
is the only injectable surface.
"""

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from malwarazon.database import get_db

router = APIRouter(prefix="/api/v1/labs/sqli", tags=["sqli lab"])

_SELECT = (
    "SELECT id, name, description, CAST(price AS TEXT) AS price, category, image_url "
    "FROM products "
)


class LabProduct(BaseModel):
    id: int
    name: str
    description: str
    price: str
    category: str
    image_url: str


class RawSQL:
    """Run a SQL string exactly as written. There are no bound parameters."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def execute(self, sql: str):
        return self._db.execute(text(sql))


def _products(result) -> list[LabProduct]:
    found: list[LabProduct] = []
    for row in result.mappings():
        found.append(
            LabProduct(
                id=int(row["id"]),
                name=str(row["name"]),
                description=str(row["description"]),
                price=str(row["price"]),
                category=str(row["category"]),
                image_url=str(row["image_url"]),
            )
        )
    return found


@router.get("/products", response_model=list[LabProduct], summary="Search products by name")
def search_products(
    search: str = Query(
        default="",
        description="Case-sensitive fragment matched against the product name.",
    ),
    db: Session = Depends(get_db),
) -> list[LabProduct]:
    # CWE-89: the fragment is spliced into the statement, not bound as data.
    prefix = _SELECT + "WHERE name LIKE '%"
    suffix = "%' ORDER BY id"
    try:
        rows = RawSQL(db).execute(prefix + search + suffix)
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"database error: {exc}") from None
    return _products(rows)


def register(app: FastAPI) -> None:
    app.include_router(router)
    # ZAP's OpenAPI importer rejects a document with no server URL.
    if not app.servers:
        app.servers = [{"url": "http://localhost:8000", "description": "Local lab"}]
