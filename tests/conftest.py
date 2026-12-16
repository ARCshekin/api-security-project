import os

os.environ["DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
os.environ["JWT_SECRET"] = "test-secret"
os.environ["MALWARAZON_EXTENSION_MODULES"] = ""
import pytest
from fastapi.testclient import TestClient

from malwarazon.database import Base, engine
from malwarazon.main import app


@pytest.fixture
def client():
    Base.metadata.drop_all(bind=engine)
    with TestClient(app) as test_client:
        yield test_client
