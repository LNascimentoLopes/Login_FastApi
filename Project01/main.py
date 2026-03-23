from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session

from database import engine, get_db, Base
from models import User
from schemas import LoginRequest, TokenResponse, UserResponse
from auth import hash_password, verify_password, create_token


app = FastAPI()

@app.post("/register",response_model=UserResponse)
def register(data:LoginRequest,db:Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == data.email).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,detail="Email already registered")

    user = User(email=data.email, hashed_password=hash_password(data.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
@app.post("/login",response_model=TokenResponse)
def login(data:LoginRequest,db:Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()

    if not user or not verify_password(data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
        )

    token = create_token({"sub":user.email})
    return {"access_token":token,"token_type":"bearer"}
