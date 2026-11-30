import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="APIShield Local JWT Validation Lab")

SECRET = secrets.token_hex(32)
ISSUER = "apishield-local-lab"
AUDIENCE = "local-test-api"

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "environment": "local-testing"
    }

@app.post("/api/login")
def login():
    now = datetime.now(timezone.utc)

    token = jwt.encode(
        {
            "sub": "1",
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "exp": now + timedelta(minutes=10)
        },
        SECRET,
        algorithm="HS256"
    )

    return {"token": token}

@app.get("/api/users/me")
def profile(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authentication required")

    try:
        jwt.decode(
            authorization[7:],
            SECRET,
            algorithms=["HS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={
                "require": ["sub", "iss", "aud", "iat", "exp"]
            }
        )
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid token")

    return {
        "id": 1,
        "name": "Synthetic Test User",
        "environment": "local-testing"
    }
