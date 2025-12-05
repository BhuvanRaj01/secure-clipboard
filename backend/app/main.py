from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy import Column, Integer, String, Text, DateTime, create_engine
from sqlalchemy.orm import Session, sessionmaker, declarative_base
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Optional
from datetime import datetime, timedelta
import uuid
import os

# --- DATABASE SETUP (Simplified for this file) ---
SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./secure_clipboard.db")
if SQLALCHEMY_DATABASE_URL.startswith("postgres://"):
    SQLALCHEMY_DATABASE_URL = SQLALCHEMY_DATABASE_URL.replace("postgres://", "postgresql://", 1)

if "sqlite" in SQLALCHEMY_DATABASE_URL:
    engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
else:
    engine = create_engine(SQLALCHEMY_DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- MODELS ---
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    salt = Column(String)
    auth_verifier = Column(String)
    encrypted_dek = Column(String)

class ClipboardItem(Base):
    __tablename__ = "clipboard_items"
    id = Column(Integer, primary_key=True, index=True)
    iv = Column(String)
    content = Column(Text)
    owner_id = Column(Integer)

# NEW TABLE: Shared Clips
class SharedClip(Base):
    __tablename__ = "shared_clips"
    id = Column(String, primary_key=True, index=True) # UUID
    encrypted_content = Column(Text) # The cipher text
    expires_at = Column(DateTime)    # When it self-destructs

Base.metadata.create_all(bind=engine)

# --- SCHEMAS ---
from pydantic import BaseModel
class UserCreate(BaseModel):
    username: str
    salt: str
    auth_verifier: str
    encrypted_dek: str

class UserLoginRequest(BaseModel):
    username: str
    auth_token: str

class ClipboardItemCreate(BaseModel):
    iv: str
    content: str

# NEW SCHEMAS
class ShareRequest(BaseModel):
    encrypted_content: str
    expiration_minutes: int # How long until it burns?

# --- APP ---
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

# --- EXISTING ENDPOINTS (Register, Login, Items) ---
@app.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == user.username).first():
        raise HTTPException(status_code=400, detail="User exists")
    db_user = User(username=user.username, salt=user.salt, auth_verifier=user.auth_verifier, encrypted_dek=user.encrypted_dek)
    db.add(db_user)
    db.commit()
    return db_user

@app.get("/salt/{username}")
def get_salt(username: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user: raise HTTPException(status_code=404, detail="User not found")
    return {"salt": user.salt}

@app.post("/login")
def login(req: UserLoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user or user.auth_verifier != req.auth_token:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"encrypted_dek": user.encrypted_dek}

@app.post("/items")
def create_item(item: ClipboardItemCreate, username: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user: raise HTTPException(status_code=404)
    db_item = ClipboardItem(iv=item.iv, content=item.content, owner_id=user.id)
    db.add(db_item)
    db.commit()
    return db_item

@app.get("/items/{username}")
def get_items(username: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user: raise HTTPException(status_code=404)
    return db.query(ClipboardItem).filter(ClipboardItem.owner_id == user.id).all()

# --- NEW ENDPOINTS: SHARING ---

@app.post("/share")
def create_share_link(req: ShareRequest, db: Session = Depends(get_db)):
    # Calculate expiration time
    expire_time = datetime.utcnow() + timedelta(minutes=req.expiration_minutes)
    
    # Create unique ID
    share_id = str(uuid.uuid4())
    
    new_share = SharedClip(
        id=share_id,
        encrypted_content=req.encrypted_content,
        expires_at=expire_time
    )
    db.add(new_share)
    db.commit()
    
    return {"share_id": share_id, "expires_at": expire_time}

@app.get("/share/{share_id}")
def get_shared_clip(share_id: str, db: Session = Depends(get_db)):
    clip = db.query(SharedClip).filter(SharedClip.id == share_id).first()
    
    if not clip:
        raise HTTPException(status_code=404, detail="Link not found or expired")
    
    # CHECK EXPIRATION
    if datetime.utcnow() > clip.expires_at:
        # It is expired! Delete it immediately (Self-destruct)
        db.delete(clip)
        db.commit()
        raise HTTPException(status_code=410, detail="This link has expired and burned 🔥")
        
    return {"encrypted_content": clip.encrypted_content, "expires_at": clip.expires_at}