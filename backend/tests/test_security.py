from app.core.security import hash_password, verify_password, hash_secret

def test_password_hashing():
    hashed=hash_password("correct-horse-battery-staple-123")
    assert hashed != "correct-horse-battery-staple-123"
    assert verify_password("correct-horse-battery-staple-123",hashed)
    assert not verify_password("incorrect",hashed)

def test_secret_hashing():
    raw="sample-secret-token"
    assert hash_secret(raw)==hash_secret(raw)
    assert hash_secret(raw)!=raw
