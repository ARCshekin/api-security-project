"""Deliberately vulnerable BOLA extension.

Reads any order by ID without verifying that the caller owns the order.
"""

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

from malwarazon.database import get_db
from malwarazon.dependencies import get_current_user
from malwarazon.models import Order, User
from malwarazon.schemas import OrderResponse

router = APIRouter(prefix="/api/v1/labs/bola", tags=["bola lab"])


@router.get("/orders/{order_id}", response_model=OrderResponse)
def get_order_bola_vulnerable(
    order_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Order:
    order = db.get(Order, order_id)  # no ownership check -> BOLA / IDOR
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    _ = order.items  # force lazy load so response serializes cleanly
    return order


def register(app: FastAPI) -> None:
    app.include_router(router)
