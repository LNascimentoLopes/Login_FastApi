import hashlib
from passlib.context import CryptContext
from jose import jwt
from datetime import datetime,timezone, timedelta

SECRET_KEY = "Nasci322$"
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def _pre_hash(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def hash_password(plain_password: str) -> str:
    return pwd_context.hash(_pre_hash(plain_password))

def verify_password(plain_password: str, hashed: str) -> bool:
    return pwd_context.verify(_pre_hash(plain_password), hashed)

def create_token(data: dict) -> str:
    payload = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    payload.update({"exp": expire})

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)