"""Remediated SQL injection extension.

The same search contract as the vulnerable variant, with the fragment passed
only as a bound parameter. LIKE wildcards in the fragment are escaped so the
value is matched as text, not as a pattern operator.
"""

from fastapi import APIRouter, Depends, FastAPI, Query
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


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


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
    statement = text(_SELECT + "WHERE name LIKE :pattern ESCAPE '\\' ORDER BY id")
    rows = db.execute(statement, {"pattern": _like_pattern(search)})
    return _products(rows)


def register(app: FastAPI) -> None:
    app.include_router(router)
    if not app.servers:
        app.servers = [{"url": "http://localhost:8000", "description": "Local lab"}]
