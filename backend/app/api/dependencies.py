from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
import jwt
from app.core.database import get_db
from app.core.security import decode_token, hash_secret
from app.models.entities import User, Membership, Agent

bearer = HTTPBearer(auto_error=False)
def current_identity(credentials: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db)):
    if not credentials: raise HTTPException(401, "Administrator authentication required")
    try: payload = decode_token(credentials.credentials, "access")
    except jwt.PyJWTError: raise HTTPException(401, "Invalid or expired administrator token")
    user = db.get(User, payload.get("sub"))
    membership = db.query(Membership).filter_by(user_id=payload.get("sub"), organization_id=payload.get("org")).first()
    if not user or not user.is_active or not membership: raise HTTPException(401, "Administrator identity is inactive")
    return {"user": user, "organization_id": payload["org"], "role": membership.role}

def agent_identity(x_agent_key: str | None = None, db: Session = Depends(get_db)):
    # Header is read explicitly by the gateway route; this helper is retained for typed service use.
    if not x_agent_key: raise HTTPException(401, "Agent credential required")
    agent = db.query(Agent).filter_by(api_key_hash=hash_secret(x_agent_key)).first()
    if not agent or agent.status != "active": raise HTTPException(401, "Agent credential invalid or agent inactive")
    return agent
