from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from malwarazon.database import get_db
from malwarazon.dependencies import get_current_user
from malwarazon.models import Order, OrderItem, Product, User
from malwarazon.schemas import CreateOrderRequest, OrderResponse

router = APIRouter(prefix="/orders", tags=["orders"])


@router.get("", response_model=list[OrderResponse])
def list_orders(
    current_user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[Order]:
    query = (
        select(Order)
        .where(Order.user_id == current_user.id)
        .options(selectinload(Order.items))
        .order_by(Order.id.desc())
    )
    return list(db.scalars(query))


@router.get("/{order_id}", response_model=OrderResponse)
def get_order(
    order_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> Order:
    query = (
        select(Order)
        .where(Order.id == order_id, Order.user_id == current_user.id)
        .options(selectinload(Order.items))
    )
    order = db.scalar(query)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    return order


@router.post("", response_model=OrderResponse, status_code=status.HTTP_201_CREATED)
def create_order(
    payload: CreateOrderRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Order:
    product_ids = {item.product_id for item in payload.items}
    products = {p.id: p for p in db.scalars(select(Product).where(Product.id.in_(product_ids)))}
    if len(products) != len(product_ids):
        raise HTTPException(status_code=400, detail="One or more products do not exist")
    total = sum(
        (products[item.product_id].price * item.quantity for item in payload.items),
        start=Decimal("0.00"),
    )
    order = Order(user_id=current_user.id, total=total)
    order.items = [
        OrderItem(
            product_id=item.product_id,
            quantity=item.quantity,
            unit_price=products[item.product_id].price,
        )
        for item in payload.items
    ]
    db.add(order)
    db.commit()
    return db.scalar(select(Order).where(Order.id == order.id).options(selectinload(Order.items)))
