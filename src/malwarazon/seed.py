from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.orm import Session

from malwarazon.models import Product, User
from malwarazon.security import hash_password

PRODUCTS = [
    {
        "name": "Packet Sniffer Pro",
        "description": "A pocket-sized network analysis companion for the curious engineer.",
        "price": Decimal("79.99"),
        "category": "Networking",
        "image_url": "https://placehold.co/600x400/eaeded/131921?text=Packet+Sniffer",
    },
    {
        "name": "Mechanical Security Keyboard",
        "description": "Tactile switches and delightfully loud incident response.",
        "price": Decimal("119.00"),
        "category": "Accessories",
        "image_url": "https://placehold.co/600x400/eaeded/131921?text=Security+Keyboard",
    },
    {
        "name": "Zero Trust Coffee Mug",
        "description": "Never trust, always verify, and keep the coffee warm.",
        "price": Decimal("18.50"),
        "category": "Office",
        "image_url": "https://placehold.co/600x400/eaeded/131921?text=Zero+Trust+Mug",
    },
]


def seed_database(db: Session) -> None:
    if db.scalar(select(Product.id).limit(1)) is None:
        db.add_all(Product(**product) for product in PRODUCTS)
    if db.scalar(select(User.id).where(User.email == "demo@example.com")) is None:
        db.add(
            User(
                email="demo@example.com",
                display_name="Demo Shopper",
                password_hash=hash_password("Malwarazon123!"),
            )
        )
    db.commit()
