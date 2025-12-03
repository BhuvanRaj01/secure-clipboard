from sqlalchemy.orm import Session
from . import models, schemas

# --- User Operations ---

def get_user_by_username(db: Session, username: str):
    return db.query(models.User).filter(models.User.username == username).first()

def create_user(db: Session, user: schemas.UserCreate):
    # We dump the schema directly into the model since the field names match
    # (username, salt, auth_verifier, encrypted_dek)
    db_user = models.User(
        username=user.username,
        salt=user.salt,
        auth_verifier=user.auth_verifier,
        encrypted_dek=user.encrypted_dek
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

# --- Clipboard Operations ---

def get_items(db: Session, user_id: int):
    # Fetch all items belonging to this user
    return db.query(models.ClipboardItem).filter(models.ClipboardItem.owner_id == user_id).all()

def create_user_item(db: Session, item: schemas.ClipboardItemCreate, user_id: int):
    # Store the encrypted blob (content) and the IV
    db_item = models.ClipboardItem(**item.dict(), owner_id=user_id)
    db.add(db_item)
    db.commit()
    db.refresh(db_item)
    return db_item