import os, tempfile
os.environ["DATABASE_URL"]="sqlite:///./test_cyberintel.db"
os.environ["SECRET_KEY"]="test-only-secret-key-not-for-production"
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import Base,engine,SessionLocal
from app.models.entities import User
from app.core.security import hash_password

@pytest.fixture(scope="session",autouse=True)
def setup_db():
    Base.metadata.drop_all(bind=engine);Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        db.add(User(username="admin",email="admin@test.local",password_hash=hash_password("StrongTestPassword!123"),role="admin"));db.commit()
    yield
    Base.metadata.drop_all(bind=engine)
@pytest.fixture
def client():
    with TestClient(app) as c: yield c
@pytest.fixture
def token(client):
    r=client.post("/api/auth/login",json={"username":"admin","password":"StrongTestPassword!123"});assert r.status_code==200
    return r.json()["access_token"]
@pytest.fixture
def headers(token): return {"Authorization":f"Bearer {token}"}
