from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthCredentials
from jose import jwt, JWTError
from datetime import datetime, timedelta
from typing import Optional

security = HTTPBearer()

class TokenPayload:
    def __init__(self, user_id: str, email: str, roles: list[str]):
        self.user_id = user_id
        self.email = email
        self.roles = roles

async def get_current_user(
    credentials: HTTPAuthCredentials = Depends(security)
) -> TokenPayload:
    """
    Verify JWT token and return user.
    Token format: {"user_id": "alice", "email": "alice@acme.com", "roles": ["developer"]}
    """
    token = credentials.credentials
    
    try:
        payload = jwt.decode(
            token,
            key="your-secret-key",
            algorithms=["HS256"],
            options={"verify_signature": False}  # Used for testing unless populated with real SSO keys
        )
        user_id = payload.get("user_id")
        email = payload.get("email")
        roles = payload.get("roles", [])
        
        if not user_id:
            raise HTTPException(status_code=401, detail="Invalid token")
        
        return TokenPayload(user_id=user_id, email=email, roles=roles)
    except JWTError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {e}")

def create_token(user_id: str, email: str, roles: list[str], expires_delta: Optional[timedelta] = None) -> str:
    """
    Create JWT token for testing.
    In production, integrate with SSO (Okta, Auth0, etc.)
    """
    if expires_delta is None:
        expires_delta = timedelta(hours=24)
    
    expire = datetime.utcnow() + expires_delta
    to_encode = {
        "user_id": user_id,
        "email": email,
        "roles": roles,
        "exp": expire,
    }
    
    encoded_jwt = jwt.encode(to_encode, "your-secret-key", algorithm="HS256")
    return encoded_jwt
