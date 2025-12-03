from sqlalchemy import Column, Integer, String, ForeignKey, Text
from sqlalchemy.orm import relationship
from .database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    
    #  "Salt": Random 16 bytes. Stored in DB (Cleartext).
    # We will store this as a hex string.
    salt = Column(String) 

    # [cite: 16, 17] The server validates an AuthToken. 
    # We store a HASH of the AuthToken here to verify the user without knowing the KEK.
    auth_verifier = Column(String)

    #  "DEK": Encrypted by KEK. Stored as Encrypted Blob.
    # This is the "vault" the user unlocks.
    encrypted_dek = Column(String)

    # Relationship to clipboard items
    items = relationship("ClipboardItem", back_populates="owner")

class ClipboardItem(Base):
    __tablename__ = "clipboard_items"

    id = Column(Integer, primary_key=True, index=True)
    
    # [cite: 32] JSON Object { "iv": "...", "content": "..." }
    # We store the IV separately as it is needed for decryption[cite: 40].
    iv = Column(String)
    
    # This is the "ciphertext + AuthTag" [cite: 31]
    content = Column(Text)
    
    owner_id = Column(Integer, ForeignKey("users.id"))
    owner = relationship("User", back_populates="items")