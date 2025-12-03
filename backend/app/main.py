from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session
from fastapi.middleware.cors import CORSMiddleware
from typing import List

from . import crud, models, schemas
from .database import SessionLocal, engine

# Create the database tables automatically
models.Base.metadata.create_all(bind=engine)

app = FastAPI()

# --- CORS Configuration ---
# This tells the backend to accept requests from ANY URL.
# This is crucial for deployment since your Frontend will be on a different URL (e.g., Netlify/Render)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow ALL origins (easiest for deployment)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Dependency to get DB session
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- API Endpoints ---

# 1. Registration (Setup)
# The client generates Salt, KEK, DEK, and AuthVerifier locally.
# The server just stores them.
@app.post("/register", response_model=schemas.User)
def register_user(user: schemas.UserCreate, db: Session = Depends(get_db)):
    db_user = crud.get_user_by_username(db, username=user.username)
    if db_user:
        raise HTTPException(status_code=400, detail="Username already registered")
    return crud.create_user(db=db, user=user)

# 2. Login Flow - Step A: Get Salt
# "Client requests the user's unique Salt from the server."
@app.get("/salt/{username}", response_model=schemas.UserSaltResponse)
def get_salt(username: str, db: Session = Depends(get_db)):
    user = crud.get_user_by_username(db, username=username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return {"salt": user.salt}

# 3. Login Flow - Step B: Verify & Unlock
# Client sends AuthToken. Server validates it and returns Encrypted DEK.
@app.post("/login", response_model=schemas.UserLoginResponse)
def login(login_req: schemas.UserLoginRequest, db: Session = Depends(get_db)):
    user = crud.get_user_by_username(db, username=login_req.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # In a real app, you might hash the incoming token again.
    # Here we compare the token sent by client against the stored verifier.
    if user.auth_verifier != login_req.auth_token:
         raise HTTPException(status_code=401, detail="Invalid Auth Token")
    
    # "Server sends the Encrypted DEK"
    return {"encrypted_dek": user.encrypted_dek}

# 4. Copy Flow (Write)
# "POST the JSON object to the server"
@app.post("/items", response_model=schemas.ClipboardItem)
def create_item(item: schemas.ClipboardItemCreate, username: str, db: Session = Depends(get_db)):
    # Note: We pass username in query param for simplicity in this demo.
    # Real apps would use a Bearer token header.
    user = crud.get_user_by_username(db, username=username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return crud.create_user_item(db=db, item=item, user_id=user.id)

# 5. Paste Flow (Read)
# "Get encrypted blobs from Server"
@app.get("/items/{username}", response_model=List[schemas.ClipboardItem])
def read_items(username: str, db: Session = Depends(get_db)):
    user = crud.get_user_by_username(db, username=username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return crud.get_items(db=db, user_id=user.id)