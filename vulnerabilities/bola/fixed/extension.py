"""Remediated BOLA extension.

Enforces object-level authorization: the order must belong to the caller.
"""

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from malwarazon.database import get_db
from malwarazon.dependencies import get_current_user
from malwarazon.models import Order, User
from malwarazon.schemas import OrderResponse

router = APIRouter(prefix="/api/v1/labs/bola", tags=["bola lab"])


@router.get("/orders/{order_id}", response_model=OrderResponse)
def get_order_bola_fixed(
    order_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Order:
    query = (
        select(Order)
        .where(Order.id == order_id, Order.user_id == current_user.id)
        .options(selectinload(Order.items))
    )
    order = db.scalar(query)
    if order is None:
        # Return 404 for both missing and foreign objects to avoid leaking existence.
        raise HTTPException(status_code=404, detail="Order not found")
    return order


def register(app: FastAPI) -> None:
    app.include_router(router)
