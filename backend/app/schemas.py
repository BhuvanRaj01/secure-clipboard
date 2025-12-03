from pydantic import BaseModel
from typing import List, Optional

# --- Clipboard Schemas ---

# This matches the JSON Object { "iv": "...", "content": "..." } from the PDF
class ClipboardItemBase(BaseModel):
    iv: str       # The initialization vector 
    content: str  # The ciphertext + AuthTag [cite: 31]

class ClipboardItemCreate(ClipboardItemBase):
    pass

class ClipboardItem(ClipboardItemBase):
    id: int
    owner_id: int

    class Config:
        from_attributes = True

# --- User/Auth Schemas ---

class UserBase(BaseModel):
    username: str

# Used during registration
# Client generates ALL of this locally before sending to server
class UserCreate(UserBase):
    salt: str           # Random 16 bytes (hex) [cite: 6]
    auth_verifier: str  # Hash of the AuthToken (proof of identity)
    encrypted_dek: str  # Encrypted Blob (Key wrapped by KEK) [cite: 6]

# Used when the client asks for the Salt (Login Step 1)
class UserSaltResponse(BaseModel):
    salt: str

# Used when the client proves identity (Login Step 2)
class UserLoginRequest(BaseModel):
    username: str
    auth_token: str # The client hashes KEK to create this [cite: 15]

# The server response containing the vault (Login Step 3)
class UserLoginResponse(BaseModel):
    encrypted_dek: str # Server sends the Encrypted DEK [cite: 20]

class User(UserBase):
    id: int
    items: List[ClipboardItem] = []

    class Config:
        from_attributes = True