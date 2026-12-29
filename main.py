from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
import jwt

app = FastAPI()

SECRET_KEY = "change-this-to-a-strong-random-secret"
ALGORITHM = "HS256"
security = HTTPBearer()

class LoginRequest(BaseModel):
    username: str
    password: str

def create_access_token(data: dict, expires_minutes: int = 15):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def require_admin(payload: dict = Depends(verify_token)):
    if payload.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return payload

@app.post("/login")
def login(user: LoginRequest):
    if user.username == "admin" and user.password == "secret123":
        role = "admin"
    elif user.username == "user" and user.password == "user123":
        role = "user"
    else:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token({"sub": user.username, "role": role})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/profile")
def get_profile(payload: dict = Depends(verify_token)):
    return {"message": "Welcome to your protected profile!", "user_data": payload}

@app.get("/admin")
def admin_dashboard(payload: dict = Depends(require_admin)):
    return {"message": "Welcome to the Admin Dashboard!", "admin": payload["sub"]}
# Add this at the bottom of main.py
@app.get("/notes")
def get_my_notes(payload: dict = Depends(verify_token)):
    return {
        "owner": payload["sub"],
        "notes": ["Hey , Hello it seems to be easy by monitoring everything in dashboard"]
    }

