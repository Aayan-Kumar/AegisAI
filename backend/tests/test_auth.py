from datetime import timedelta
from app.core.security import create_access_token
from app.core.security import get_current_user
from app.main import app


def test_register_success(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "test@example.com",
            "password": "TestPass123!"
        }
    )
    assert response.status_code == 201


def test_register_duplicate_email(client):
    user_data = {
        "email": "duplicate@example.com",
        "password": "TestPass123!"
    }
    client.post("/api/v1/auth/register", json=user_data)
    response = client.post("/api/v1/auth/register", json=user_data)
    assert response.status_code == 400


def test_login_success(client):
    register_data = {
        "email": "login@example.com",
        "password": "TestPass123!"
    }
    client.post("/api/v1/auth/register", json=register_data)
    response = client.post(
        "/api/v1/auth/login",
        data={
            "username": register_data["email"],
            "password": register_data["password"]
        }
    )
    assert response.status_code == 200
    response_data = response.json()
    assert "access_token" in response_data
    assert response_data["token_type"] == "bearer"


def test_login_wrong_password(client):
    register_data = {
        "email": "wrongpass@example.com",
        "password": "CorrectPass123!"
    }
    client.post("/api/v1/auth/register", json=register_data)
    response = client.post(
        "/api/v1/auth/login",
        data={
            "username": register_data["email"],
            "password": "wrongpassword"
        }
    )
    assert response.status_code == 401


def test_invalid_token_returns_401(client):
    # Remove mock auth so real token validation runs
    app.dependency_overrides.pop(get_current_user, None)
    
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer invalidtoken"}
    )
    assert response.status_code == 401


def test_expired_token_returns_401(client):
    # Remove mock auth so real token validation runs
    app.dependency_overrides.pop(get_current_user, None)
    
    expired_token = create_access_token(
        data={"sub": "expired@example.com"},
        expires_delta=timedelta(minutes=-1)
    )
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"}
    )
    assert response.status_code == 401


def test_register_full_name_exceeds_max_length(client):
    """Test that full_name exceeding 100 characters returns 422"""
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "test@example.com",
            "password": "TestPass123!",
            "full_name": "a" * 101
        }
    )

    assert response.status_code == 422
    error_detail = response.json()
    assert "full_name" in str(error_detail).lower() or "max" in str(error_detail).lower()


def test_register_company_name_exceeds_max_length(client):
    """Test that company_name exceeding 100 characters returns 422"""
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "test@example.com",
            "password": "TestPass123!",
            "company_name": "a" * 101
        }
    )

    assert response.status_code == 422
    error_detail = response.json()
    assert "company_name" in str(error_detail).lower() or "max" in str(error_detail).lower()


def test_register_with_valid_full_name_length(client):
    """Test that full_name with exactly 100 characters is accepted"""
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "validname@example.com",
            "password": "TestPass123!",
            "full_name": "a" * 100
        }
    )

    assert response.status_code == 201


def test_register_with_valid_company_name_length(client):
    """Test that company_name with exactly 100 characters is accepted"""
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "validcompany@example.com",
            "password": "TestPass123!",
            "company_name": "a" * 100
        }
    )

    assert response.status_code == 201


def test_register_with_both_fields_at_max_length(client):
    """Test that both full_name and company_name at 100 characters are accepted"""
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": "testboth@example.com",
            "password": "TestPass123!",
            "full_name": "a" * 100,
            "company_name": "b" * 100
        }
    )

    assert response.status_code == 201


# ── Password strength validation tests ──────────────────────────────────────

def test_register_weak_password_too_short(client):
    """Passwords shorter than 8 characters must be rejected with 422."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weakpw1@example.com", "password": "Ab1!"}
    )
    assert response.status_code == 422
    assert "8 characters" in str(response.json())


def test_register_weak_password_no_uppercase(client):
    """Passwords without an uppercase letter must be rejected with 422."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weakpw2@example.com", "password": "nouppercase1!"}
    )
    assert response.status_code == 422
    assert "uppercase" in str(response.json())


def test_register_weak_password_no_digit(client):
    """Passwords without a digit must be rejected with 422."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weakpw3@example.com", "password": "NoDigitHere!"}
    )
    assert response.status_code == 422
    assert "digit" in str(response.json())


def test_register_weak_password_no_special_char(client):
    """Passwords without a special character must be rejected with 422."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weakpw4@example.com", "password": "NoSpecial123"}
    )
    assert response.status_code == 422
    assert "special character" in str(response.json())


def test_register_common_weak_passwords(client):
    """Common weak passwords like '123456' and 'password' must be rejected."""
    for pw in ["123456", "password", "abc"]:
        response = client.post(
            "/api/v1/auth/register",
            json={"email": f"weak_{pw}@example.com", "password": pw}
        )
        assert response.status_code == 422, f"Expected 422 for password: {pw!r}"


def test_register_strong_password_accepted(client):
    """A password meeting all requirements should allow successful registration."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "strongpw@example.com", "password": "StrongPass1!"}
    )
    assert response.status_code == 201


# ── Pydantic 422 error structure tests ──────────────────────────────────────

def test_register_invalid_email_returns_422(client):
    """An invalid email format should return 422 with a structured Pydantic error."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "TestPass123!"}
    )
    assert response.status_code == 422
    detail = response.json()["detail"]
    # FastAPI/Pydantic returns detail as a list of error objects
    assert isinstance(detail, list)
    assert any("email" in str(item).lower() or "valid" in str(item).lower() for item in detail)


def test_register_missing_required_fields_returns_422(client):
    """Submitting an empty body should return 422."""
    response = client.post("/api/v1/auth/register", json={})
    assert response.status_code == 422