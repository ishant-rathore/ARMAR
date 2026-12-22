"""Tests for Module B (websites), E (Gemini encrypted config), F (detection lab allowlist), H (learning)."""

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.crypto_store import decrypt_secret, encrypt_secret, mask_secret
from app.database import Base, get_db
from app.main import app


def test_fernet_encryption_roundtrip_and_mask():
    secret = "AIzaSyTestFakeKey1234567890"
    enc = encrypt_secret(secret)
    assert enc != secret
    assert decrypt_secret(enc) == secret
    assert mask_secret(secret).startswith("AIza")
    assert mask_secret(secret).endswith("7890")
    assert "FakeKey" not in mask_secret(secret)


def test_new_modules_end_to_end(tmp_path):
    db_file = tmp_path / "live_lab_test.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine)

    def override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    try:
        client = TestClient(app)

        # Login as admin
        login = client.post("/api/auth/login", json={"username": "admin", "passcode": "armar-admin"})
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        # Module B: default isolated test lab seeded as disconnected until verified
        sites = client.get("/api/websites")
        assert sites.status_code == 200
        assert sites.json()["count"] >= 1
        assert sites.json()["websites"][0]["url"] == "http://localhost:3001"

        # Module E: Gemini config saves encrypted & NEVER returns raw key
        saved = client.post(
            "/api/settings/ai",
            headers=headers,
            json={"api_key": "AIzaSyDummySecretValue9999", "model": "gemini-2.5-flash"},
        )
        assert saved.status_code == 200
        body = saved.json()
        assert body["has_key"] is True
        assert "AIzaSyDummySecretValue9999" not in str(body)
        assert body["key_masked"].endswith("9999")

        # Delete removes key cleanly
        deleted = client.delete("/api/settings/ai", headers=headers)
        assert deleted.status_code == 200
        assert deleted.json()["has_key"] is False

        # Module F: Red Team / Detection Lab allowlist strictly rejects external URLs
        denied = client.post(
            "/api/detection-lab/run",
            json={"test_id": "sqli_probe", "target_url": "http://example.com"},
        )
        assert denied.status_code == 403
        catalog = client.get("/api/detection-lab/tests")
        assert catalog.status_code == 200
        assert len(catalog.json()["tests"]) == 9

        # Module H: Learning feedback & rule proposal
        sim = client.post("/api/incidents/simulate")
        inc_id = sim.json()["id"]
        fb = client.post(
            "/api/learning/feedback",
            headers=headers,
            json={"incident_id": inc_id, "label": "true_positive", "note": "Confirmed lab test"},
        )
        assert fb.status_code == 200
        fb_list = client.get("/api/learning/feedback")
        assert fb_list.json()["summary"]["true_positive"] == 1
        assert fb_list.json()["llm_self_training"] is False

        prop = client.post(
            "/api/learning/rules/propose",
            headers=headers,
            json={
                "version": "v0.2",
                "description": "Tighten approval threshold to 70",
                "auth_failure_threshold": 3,
                "approval_threshold": 70,
            },
        )
        assert prop.status_code == 200
        prop_id = prop.json()["proposal_id"]
        approved = client.post(f"/api/learning/rules/{prop_id}/approve", headers=headers)
        assert approved.status_code == 200
        assert approved.json()["status"] == "approved"
    finally:
        app.dependency_overrides.clear()
