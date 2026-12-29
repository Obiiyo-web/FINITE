from datetime import datetime, timedelta, timezone
from uuid import uuid4
from fastapi import APIRouter, Depends, HTTPException, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import desc
import jwt
from app.core.database import get_db
from app.core.security import new_secret, hash_secret, create_badge_token, decode_token, encrypt_secret, decrypt_secret
from app.models.entities import Agent, Resource, Policy, Badge, AuditEvent, AccessRequest, IntegrationConnection
from app.services.audit import append_event, verify_chain
from app.api.dependencies import current_identity
import httpx
from pathlib import Path
import os
import base64

router = APIRouter(tags=["platform"])
OPS = {"read", "search", "write", "update", "delete", "execute", "share"}
CLASSIFICATIONS = {"public", "internal", "confidential", "restricted"}
LOCAL_FILE_MAX_BYTES = 5 * 1024 * 1024
UPLOAD_MAX_BYTES = 10 * 1024 * 1024
LOCAL_FILE_MAX_ITEMS = 500
TEXT_SUFFIXES = {".txt", ".md", ".markdown", ".csv", ".json", ".yaml", ".yml", ".xml", ".html", ".htm", ".log", ".py", ".js", ".ts", ".tsx", ".jsx", ".css", ".ini", ".cfg", ".conf"}


def org_id(identity): return identity["organization_id"]
def log_event(db, org, operation, decision, reason, actor_type="admin", actor_id=None, agent_id=None, resource_id=None, event_type="access", request_id=None):
    return append_event(db,organization_id=org,operation=operation,decision=decision,reason=reason,actor_type=actor_type,
        actor_id=actor_id,agent_id=agent_id,resource_id=resource_id,event_type=event_type,request_id=request_id or str(uuid4()))


class AgentIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = ""
    owner: str = ""
    agent_type: str = "assistant"
class ResourceIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    resource_type: str = "file"
    classification: str = "internal"
    owner: str = ""
    content: str = ""
    metadata: dict = {}
class PolicyIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = ""
    agent_ids: list[str] = []
    resource_ids: list[str] = []
    operations: list[str] = []
    classifications: list[str] = []
    requires_approval: bool = False
class IssueBadgeIn(BaseModel):
    agent_id: str
    task_id: str = Field(min_length=1, max_length=160)
    ttl_seconds: int = Field(default=1800, ge=60, le=3600)
class EscalationIn(BaseModel):
    resource_id: str
    operation: str
    justification: str = Field(min_length=10, max_length=2000)
class ReviewIn(BaseModel):
    decision: str
class IntegrationIn(BaseModel):
    provider: str
    name: str = Field(min_length=1, max_length=160)
    external_id: str = ""
    access_token: str = ""

@router.get("/me")
def me(identity=Depends(current_identity)):
    u=identity["user"]; return {"user_id":u.id,"email":u.email,"full_name":u.full_name,"organization_id":org_id(identity),"role":identity["role"]}

@router.get("/dashboard")
def dashboard(identity=Depends(current_identity), db:Session=Depends(get_db)):
    org=org_id(identity)
    agents=db.query(Agent).filter_by(organization_id=org).all(); badges=db.query(Badge).filter_by(organization_id=org).all()
    resources=db.query(Resource).filter_by(organization_id=org).all(); requests=db.query(AccessRequest).filter_by(organization_id=org).all()
    events=db.query(AuditEvent).filter_by(organization_id=org).order_by(desc(AuditEvent.created_at)).limit(8).all()
    now=datetime.now(timezone.utc)
    active_badges=sum(1 for b in badges if not b.revoked_at and (b.expires_at.replace(tzinfo=timezone.utc) if b.expires_at.tzinfo is None else b.expires_at)>now)
    return {"total_agents":len(agents),"active_agents":sum(a.status=="active" for a in agents),"active_badges":active_badges,
      "pending_requests":sum(r.status=="pending" for r in requests),"denied_requests":sum(e.decision=="deny" for e in events),
      "resources":len(resources),"recent_events":[{"id":e.id,"operation":e.operation,"decision":e.decision,"reason":e.reason,"created_at":e.created_at.isoformat()} for e in events]}

@router.get("/agents")
def list_agents(identity=Depends(current_identity), db:Session=Depends(get_db)):
    rows=db.query(Agent).filter_by(organization_id=org_id(identity)).order_by(desc(Agent.created_at)).all()
    return [{"id":a.id,"name":a.name,"description":a.description,"owner":a.owner,"agent_type":a.agent_type,"status":a.status,"created_at":a.created_at.isoformat(),"last_activity":a.last_activity.isoformat() if a.last_activity else None} for a in rows]

@router.post("/agents", status_code=201)
def create_agent(body:AgentIn, identity=Depends(current_identity), db:Session=Depends(get_db)):
    key="u aal_".replace(" ","")+new_secret()
    a=Agent(organization_id=org_id(identity),name=body.name,description=body.description,owner=body.owner,agent_type=body.agent_type,api_key_hash=hash_secret(key))
    db.add(a); log_event(db,org_id(identity),"agent.register","allow","Agent registered",actor_id=identity["user"].id,event_type="agent")
    db.commit(); db.refresh(a)
    return {"id":a.id,"name":a.name,"status":a.status,"api_key":key,"warning":"Copy this key now. It cannot be retrieved again."}

@router.patch("/agents/{agent_id}/{action}")
def agent_action(agent_id:str, action:str, identity=Depends(current_identity), db:Session=Depends(get_db)):
    if action not in {"suspend","activate","revoke"}: raise HTTPException(400,"Unsupported action")
    a=db.query(Agent).filter_by(id=agent_id,organization_id=org_id(identity)).first()
    if not a: raise HTTPException(404,"Agent not found")
    a.status={"suspend":"suspended","activate":"active","revoke":"revoked"}[action]
    log_event(db,org_id(identity),f"agent.{action}","allow",f"Agent {action}d",actor_id=identity["user"].id,agent_id=a.id,event_type="agent")
    db.commit(); return {"id":a.id,"status":a.status}

@router.get("/resources")
def list_resources(identity=Depends(current_identity), db:Session=Depends(get_db)):
    rows=db.query(Resource).filter_by(organization_id=org_id(identity)).all()
    return [{"id":r.id,"name":r.name,"resource_type":r.resource_type,"classification":r.classification,"owner":r.owner,"connection_status":r.connection_status} for r in rows]

@router.post("/resources",status_code=201)
def create_resource(body:ResourceIn, identity=Depends(current_identity), db:Session=Depends(get_db)):
    if body.classification not in CLASSIFICATIONS: raise HTTPException(400,"Invalid classification")
    if body.resource_type not in {"file","folder","api","database","email","application"}: raise HTTPException(400,"Invalid resource type")
    local_path=(body.metadata or {}).get("local_path")
    if (body.metadata or {}).get("provider") == "local_files":
        if not local_path: raise HTTPException(400,"A local file or folder path is required")
        path=Path(os.path.expandvars(os.path.expanduser(local_path))).resolve(strict=False)
        if not path.exists(): raise HTTPException(400,"Local path does not exist")
        if path.is_symlink(): raise HTTPException(400,"Symlinks are not permitted")
        if path.is_file():
            root=path.parent.resolve()
            if path.suffix.lower() not in TEXT_SUFFIXES: raise HTTPException(400,"Unsupported local file type")
            if path.stat().st_size>LOCAL_FILE_MAX_BYTES: raise HTTPException(400,"Local file exceeds 5 MB limit")
            try: path.read_text(encoding="utf-8")
            except UnicodeDecodeError: raise HTTPException(400,"Local file must be UTF-8 text")
            metadata={"provider":"local_files","absolute_path":str(path.resolve()),"root_path":str(root),"size":path.stat().st_size,"mimeType":"text/plain"}
            r=Resource(organization_id=org_id(identity),name=body.name or path.name,resource_type="file",classification=body.classification,owner=body.owner,content="",metadata_json=metadata,connection_status="connected")
            db.add(r); db.flush(); log_event(db,org_id(identity),"resource.register","allow","Local file resource registered",actor_id=identity["user"].id,resource_id=r.id,event_type="resource")
            db.commit(); db.refresh(r)
            return {"id":r.id,"name":r.name,"classification":r.classification,"resource_type":r.resource_type,"connection_status":"connected"}
        if path.is_dir():
            root=path.resolve()
            created=[]
            for item in root.rglob("*"):
                if len(created)>=LOCAL_FILE_MAX_ITEMS: break
                if item.is_symlink() or not item.is_file(): continue
                resolved=item.resolve(strict=False)
                if not is_path_within_root(resolved,root): continue
                if resolved.suffix.lower() not in TEXT_SUFFIXES or resolved.stat().st_size>LOCAL_FILE_MAX_BYTES: continue
                try: resolved.read_text(encoding="utf-8")
                except (UnicodeDecodeError,OSError): continue
                relative=resolved.relative_to(root).as_posix()
                metadata={"provider":"local_files","absolute_path":str(resolved),"root_path":str(root),"size":resolved.stat().st_size,"mimeType":"text/plain"}
                r=Resource(organization_id=org_id(identity),name=relative,resource_type="file",classification=body.classification,owner=body.owner,content="",metadata_json=metadata,connection_status="connected")
                db.add(r); db.flush(); created.append(r.id)
                log_event(db,org_id(identity),"resource.register","allow","Local folder file resource registered",actor_id=identity["user"].id,resource_id=r.id,event_type="resource")
            if not created: raise HTTPException(400,"No readable UTF-8 text files found in the folder")
            db.commit()
            return {"id":created[0],"name":body.name or root.name,"classification":body.classification,"resource_type":"folder","connection_status":"connected","synced":len(created),"resource_ids":created}
        raise HTTPException(400,"Local path must be a file or folder")
    uploaded=(body.metadata or {}).get("upload")
    if uploaded:
        if uploaded.get("encoding") != "base64": raise HTTPException(400,"Unsupported upload encoding")
        try:
            payload=base64.b64decode(uploaded.get("data",""),validate=True)
        except Exception:
            raise HTTPException(400,"Invalid uploaded file data") from None
        if len(payload)>UPLOAD_MAX_BYTES: raise HTTPException(400,"Uploaded file exceeds 10 MB limit")
        mime=str(uploaded.get("mime_type") or "application/octet-stream")
        metadata={"provider":"uploaded","upload":True,"mime_type":mime,"filename":uploaded.get("filename") or body.name,"size":len(payload),"encoding":"base64","data":base64.b64encode(payload).decode("ascii")}
        r=Resource(organization_id=org_id(identity),name=uploaded.get("filename") or body.name,resource_type="file",classification=body.classification,owner=body.owner,content="",metadata_json=metadata,connection_status="connected")
        db.add(r); db.flush(); log_event(db,org_id(identity),"resource.upload","allow","Uploaded resource registered",actor_id=identity["user"].id,resource_id=r.id,event_type="resource")
        db.commit(); db.refresh(r)
        return {"id":r.id,"name":r.name,"classification":r.classification,"resource_type":"file","connection_status":"connected","upload":{"mime_type":mime,"size":len(payload)}}
    r=Resource(organization_id=org_id(identity),name=body.name,resource_type=body.resource_type,classification=body.classification,owner=body.owner,content=body.content,metadata_json=body.metadata,connection_status="connected")
    db.add(r); db.flush(); log_event(db,org_id(identity),"resource.register","allow","Resource registered",actor_id=identity["user"].id,resource_id=r.id,event_type="resource")
    db.commit(); db.refresh(r); return {"id":r.id,"name":r.name,"classification":r.classification,"resource_type":r.resource_type}

@router.get("/policies")
def list_policies(identity=Depends(current_identity),db:Session=Depends(get_db)):
    rows=db.query(Policy).filter_by(organization_id=org_id(identity)).all()
    return [{"id":p.id,"name":p.name,"description":p.description,"agent_ids":p.agent_ids,"resource_ids":p.resource_ids,"operations":p.operations,"classifications":p.classifications,"requires_approval":p.requires_approval,"active":p.active,"version":p.version} for p in rows]

@router.post("/policies",status_code=201)
def create_policy(body:PolicyIn,identity=Depends(current_identity),db:Session=Depends(get_db)):
    org=org_id(identity)
    if not body.operations or any(x not in OPS for x in body.operations): raise HTTPException(400,"Policy must contain valid operations")
    if any(x not in CLASSIFICATIONS for x in body.classifications): raise HTTPException(400,"Invalid classification")
    if body.agent_ids and db.query(Agent).filter(Agent.organization_id==org,Agent.id.in_(body.agent_ids)).count()!=len(set(body.agent_ids)): raise HTTPException(400,"Policy contains an agent outside this organisation")
    if body.resource_ids and db.query(Resource).filter(Resource.organization_id==org,Resource.id.in_(body.resource_ids)).count()!=len(set(body.resource_ids)): raise HTTPException(400,"Policy contains a resource outside this organisation")
    p=Policy(organization_id=org,name=body.name,description=body.description,agent_ids=body.agent_ids,resource_ids=body.resource_ids,operations=body.operations,classifications=body.classifications,requires_approval=body.requires_approval)
    db.add(p); log_event(db,org,"policy.create","allow","Policy created",actor_id=identity["user"].id,event_type="policy"); db.commit(); db.refresh(p)
    return {"id":p.id,"name":p.name,"version":p.version}

@router.post("/badges",status_code=201)
def issue_badge(body:IssueBadgeIn,identity=Depends(current_identity),db:Session=Depends(get_db)):
    org=org_id(identity); agent=db.query(Agent).filter_by(id=body.agent_id,organization_id=org,status="active").first()
    if not agent: raise HTTPException(404,"Active agent not found")
    policies=db.query(Policy).filter_by(organization_id=org,active=True).all()
    scopes=[]; policy_versions=[]
    for p in policies:
        if p.requires_approval: continue
        if p.agent_ids and agent.id not in p.agent_ids: continue
        for r in db.query(Resource).filter_by(organization_id=org).all():
            if p.resource_ids and r.id not in p.resource_ids: continue
            if p.classifications and r.classification not in p.classifications: continue
            ops=[op for op in p.operations if op in OPS]
            if ops: scopes.append({"resource_id":r.id,"operations":sorted(set(ops))}); policy_versions.append(p.version)
    # Merge duplicate grants and preserve least-privilege exact resource scopes.
    merged={}
    for s in scopes: merged.setdefault(s["resource_id"],set()).update(s["operations"])
    scopes=[{"resource_id":rid,"operations":sorted(ops)} for rid,ops in merged.items()]
    if not scopes: raise HTTPException(403,"No applicable grants; default deny")
    expires=datetime.now(timezone.utc)+timedelta(seconds=body.ttl_seconds)
    badge=Badge(organization_id=org,agent_id=agent.id,task_id=body.task_id,scopes=scopes,policy_version=max(policy_versions or [1]),expires_at=expires)
    db.add(badge); db.flush(); token=create_badge_token(badge_id=badge.id,agent_id=agent.id,organization_id=org,task_id=body.task_id,scopes=scopes,expires_at=expires)
    log_event(db,org,"badge.issue","allow","Temporary visitor badge issued",actor_id=identity["user"].id,agent_id=agent.id,event_type="badge"); db.commit()
    return {"badge_id":badge.id,"agent_id":agent.id,"task_id":body.task_id,"scopes":scopes,"expires_at":expires.isoformat(),"visitor_token":token,"warning":"Store this token securely. It is shown only once."}

@router.get("/badges")
def list_badges(identity=Depends(current_identity),db:Session=Depends(get_db)):
    rows=db.query(Badge).filter_by(organization_id=org_id(identity)).order_by(desc(Badge.created_at)).all()
    now=datetime.now(timezone.utc)
    out=[]
    for b in rows:
        exp=b.expires_at if b.expires_at.tzinfo else b.expires_at.replace(tzinfo=timezone.utc)
        out.append({"id":b.id,"agent_id":b.agent_id,"task_id":b.task_id,"scopes":b.scopes,"expires_at":exp.isoformat(),"status":"revoked" if b.revoked_at else "expired" if exp<=now else "active"})
    return out

@router.post("/badges/{badge_id}/revoke")
def revoke_badge(badge_id:str,identity=Depends(current_identity),db:Session=Depends(get_db)):
    b=db.query(Badge).filter_by(id=badge_id,organization_id=org_id(identity)).first()
    if not b: raise HTTPException(404,"Badge not found")
    b.revoked_at=datetime.now(timezone.utc); log_event(db,org_id(identity),"badge.revoke","allow","Badge revoked by administrator",actor_id=identity["user"].id,agent_id=b.agent_id,event_type="badge"); db.commit()
    return {"badge_id":b.id,"status":"revoked"}

@router.get("/access-requests")
def list_requests(identity=Depends(current_identity),db:Session=Depends(get_db)):
    rows=db.query(AccessRequest).filter_by(organization_id=org_id(identity)).order_by(desc(AccessRequest.created_at)).all()
    return [{"id":r.id,"agent_id":r.agent_id,"resource_id":r.resource_id,"operation":r.operation,"justification":r.justification,"status":r.status,"created_at":r.created_at.isoformat()} for r in rows]

@router.post("/access-requests/{request_id}/review")
def review_request(request_id:str,body:ReviewIn,identity=Depends(current_identity),db:Session=Depends(get_db)):
    if body.decision not in {"approve","reject"}: raise HTTPException(400,"Decision must be approve or reject")
    r=db.query(AccessRequest).filter_by(id=request_id,organization_id=org_id(identity)).first()
    if not r: raise HTTPException(404,"Request not found")
    if r.status!="pending": raise HTTPException(409,"Request already reviewed")
    r.status="approved" if body.decision=="approve" else "rejected"; r.reviewed_by=identity["user"].id; r.reviewed_at=datetime.now(timezone.utc)
    if body.decision=="approve":
        p=Policy(organization_id=org_id(identity),name=f"Approved escalation {r.id[:8]}",description="Created by human-approved access escalation",agent_ids=[r.agent_id],resource_ids=[r.resource_id],operations=[r.operation],classifications=[],requires_approval=False)
        db.add(p)
    log_event(db,org_id(identity),"access_request.review","allow",f"Request {r.status}",actor_id=identity["user"].id,agent_id=r.agent_id,resource_id=r.resource_id,event_type="approval"); db.commit()
    return {"id":r.id,"status":r.status,"note":"Issue a new badge to include approved permissions."}

@router.get("/audit")
def audit(identity=Depends(current_identity),db:Session=Depends(get_db),limit:int=100):
    rows=db.query(AuditEvent).filter_by(organization_id=org_id(identity)).order_by(desc(AuditEvent.created_at)).limit(min(max(limit,1),500)).all()
    return [{"id":e.id,"previous_hash":e.previous_hash,"event_hash":e.event_hash,"actor_type":e.actor_type,"actor_id":e.actor_id,"agent_id":e.agent_id,"resource_id":e.resource_id,"operation":e.operation,"decision":e.decision,"reason":e.reason,"request_id":e.request_id,"event_type":e.event_type,"created_at":e.created_at.isoformat()} for e in rows]

@router.get("/audit/verify")
def verify_audit(identity=Depends(current_identity),db:Session=Depends(get_db)):
    rows=db.query(AuditEvent).filter_by(organization_id=org_id(identity)).order_by(AuditEvent.sequence).all()
    return {"valid":verify_chain(rows),"events_checked":len(rows),"note":"Hash chaining is tamper-evident; production deployments should also export signed checkpoints to immutable storage."}

@router.post("/agent/access-requests",status_code=201)
def agent_escalation(body:EscalationIn,x_agent_key:str|None=Header(default=None),identity_token:str|None=Header(default=None),db:Session=Depends(get_db)):
    if not x_agent_key: raise HTTPException(401,"X-Agent-Key required")
    from app.models.entities import Agent
    agent=db.query(Agent).filter_by(api_key_hash=hash_secret(x_agent_key),status="active").first()
    if not agent: raise HTTPException(401,"Agent credential invalid")
    resource=db.query(Resource).filter_by(id=body.resource_id,organization_id=agent.organization_id).first()
    if not resource: raise HTTPException(404,"Resource not found")
    if body.operation not in OPS: raise HTTPException(400,"Unsupported operation")
    req=AccessRequest(organization_id=agent.organization_id,agent_id=agent.id,resource_id=resource.id,operation=body.operation,justification=body.justification)
    db.add(req); log_event(db,agent.organization_id,"access_request.create","pending","Agent requested additional permission",actor_type="agent",agent_id=agent.id,resource_id=resource.id,event_type="approval"); db.commit(); db.refresh(req)
    return {"id":req.id,"status":req.status}

@router.post("/gateway/resources/{resource_id}")
def gateway(resource_id:str,request:Request,operation:str="read",authorization:str|None=Header(default=None),db:Session=Depends(get_db)):
    request_id=request.headers.get("x-request-id",str(uuid4()))
    token=authorization[7:] if authorization and authorization.lower().startswith("bearer ") else None
    agent_id=org=None; decision="deny"; reason="Missing or invalid visitor badge"; result=None
    try:
        if not token: raise ValueError("Missing visitor badge")
        claims=decode_token(token,"visitor_badge",allow_expired=True); agent_id=claims.get("sub"); org=claims.get("org")
        badge=db.query(Badge).filter_by(id=claims.get("bid"),agent_id=agent_id,organization_id=org).first()
        agent=db.query(Agent).filter_by(id=agent_id,organization_id=org).first()
        if not badge or not agent: raise ValueError("Unknown badge or agent")
        if badge.revoked_at: raise ValueError("Badge revoked")
        now=datetime.now(timezone.utc); expiry=badge.expires_at if badge.expires_at.tzinfo else badge.expires_at.replace(tzinfo=timezone.utc)
        if expiry<=now: raise ValueError("Badge expired")
        if agent.status!="active": raise ValueError("Agent inactive")
        if claims.get("task")!=badge.task_id: raise ValueError("Task binding mismatch")
        if claims.get("scopes") != badge.scopes: raise ValueError("Badge scope integrity mismatch")
        resource=db.query(Resource).filter_by(id=resource_id,organization_id=org).first()
        if not resource: raise ValueError("Resource not found in this organisation")
        scope=next((s for s in badge.scopes if s.get("resource_id")==resource_id),None)
        if not scope or operation not in scope.get("operations",[]): raise ValueError("Badge scope does not permit this operation")
        # Re-evaluate current policies on every request; revoked or changed grants do not remain usable.
        policies=db.query(Policy).filter_by(organization_id=org,active=True).all()
        currently_allowed=False
        for p in policies:
            if p.requires_approval: continue
            if p.agent_ids and agent_id not in p.agent_ids: continue
            if p.resource_ids and resource_id not in p.resource_ids: continue
            if p.classifications and resource.classification not in p.classifications: continue
            if operation in p.operations: currently_allowed=True; break
        if not currently_allowed: raise ValueError("No current policy grants this operation")
        if operation not in {"read","search"}: raise ValueError("This MVP connector is read-only")
        decision="allow"; reason="Badge, resource scope and current policy validated"
        if operation == "read":
            result=read_local_resource(resource)
        else:
            result={"resource_id":resource.id,"name":resource.name,"classification":resource.classification,"content":resource.name}
        agent.last_activity=now
    except (ValueError,jwt.PyJWTError) as exc:
        reason=str(exc)
    except Exception:
        reason="Access validation failed"
    if org:
        log_event(db,org,operation,decision,reason,actor_type="agent",agent_id=agent_id,resource_id=resource_id,request_id=request_id)
        db.commit()
    if decision!="allow": raise HTTPException(403,{"decision":"deny","reason":reason,"request_id":request_id})
    return {"decision":"allow","request_id":request_id,"data":result}

@router.get("/integrations")
def list_integrations(identity=Depends(current_identity), db:Session=Depends(get_db)):
    rows=db.query(IntegrationConnection).filter_by(organization_id=org_id(identity)).all()
    return [{"id":r.id,"provider":r.provider,"name":r.name,"external_id":r.external_id,"status":r.status,"metadata":r.metadata_json,"created_at":r.created_at.isoformat()} for r in rows]

@router.post("/integrations", status_code=201)
def connect_integration(body: IntegrationIn, identity=Depends(current_identity), db: Session = Depends(get_db)):
    provider = body.provider.lower()
    if provider not in {"google_drive","google_docs","gmail","notion","onedrive","sharepoint","dropbox","slack","github","postgresql","rest_api","local_files"}:
        raise HTTPException(400,"Unsupported integration provider")
    if provider == "local_files":
        resolve_local_root(body.external_id)
    elif not body.access_token:
        raise HTTPException(400,"An access token or credential is required")
    r = IntegrationConnection(organization_id=org_id(identity),provider=provider,name=body.name,external_id=body.external_id,
                             credential_ciphertext=encrypt_secret(body.access_token),metadata_json={"configured":True})
    db.add(r); db.flush(); log_event(db,org_id(identity),"integration.connect","allow",f"{provider} integration connected",actor_id=identity["user"].id,event_type="integration")
    db.commit(); db.refresh(r)
    return {"id":r.id,"provider":r.provider,"name":r.name,"status":r.status,"warning":"Store provider credentials securely; rotate them if exposed."}

@router.post("/integrations/{integration_id}/sync")
def sync_integration(integration_id:str, identity=Depends(current_identity), db:Session=Depends(get_db)):
    connection=db.query(IntegrationConnection).filter_by(id=integration_id,organization_id=org_id(identity)).first()
    if not connection: raise HTTPException(404,"Integration not found")
    created=[]
    items=[]
    try:
        provider_token=decrypt_secret(connection.credential_ciphertext)
        if connection.provider == "local_files":
            root = resolve_local_root(connection.external_id)
            items = []
            for path in root.rglob("*"):
                if len(items) >= LOCAL_FILE_MAX_ITEMS:
                    break
                if path.is_symlink() or not path.is_file():
                    continue
                resolved = path.resolve(strict=False)
                if not is_path_within_root(resolved, root):
                    continue
                if resolved.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                if resolved.stat().st_size > LOCAL_FILE_MAX_BYTES:
                    continue
                relative = resolved.relative_to(root).as_posix()
                items.append({"id":str(resolved),"name":relative,"mimeType":"text/plain","absolute_path":str(resolved),"root_path":str(root),"size":resolved.stat().st_size})
        elif connection.provider in {"google_drive","google_docs"}:
            response=httpx.get("https://www.googleapis.com/drive/v3/files",headers={"Authorization":f"Bearer {provider_token}"},params={"fields":"files(id,name,mimeType,description)","pageSize":"100"},timeout=10)
            response.raise_for_status()
            items=response.json().get("files",[])
        elif connection.provider=="notion":
            response=httpx.post("https://api.notion.com/v1/search",headers={"Authorization":f"Bearer {provider_token}","Notion-Version":"2022-06-28","Content-Type":"application/json"},json={"page_size":100},timeout=10)
            response.raise_for_status()
            items=[{"id":x.get("id"),"name":((x.get("properties",{}).get("title",{}).get("title") or [{}])[0].get("plain_text") if isinstance(x.get("properties",{}),dict) else None) or x.get("url") or x.get("id"),"mimeType":"notion/page"} for x in response.json().get("results",[])]
        elif connection.provider=="rest_api":
            response=httpx.get(connection.external_id or "",timeout=10)
            response.raise_for_status()
            items=[{"id":connection.external_id,"name":connection.name,"mimeType":"application/json"}]
        elif connection.provider=="slack":
            response=httpx.post("https://slack.com/api/conversations.list",headers={"Authorization":f"Bearer {provider_token}"},json={"limit":100},timeout=10)
            response.raise_for_status(); payload=response.json()
            if not payload.get("ok"): raise httpx.HTTPError(payload.get("error","Slack authentication failed"))
            items=[{"id":c.get("id"),"name":c.get("name") or c.get("id"),"mimeType":"slack/channel"} for c in payload.get("channels",[])]
        elif connection.provider=="github":
            response=httpx.get("https://api.github.com/user/repos",headers={"Authorization":f"Bearer {provider_token}","Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"},params={"per_page":100},timeout=10)
            response.raise_for_status(); items=[{"id":str(r.get("id")),"name":r.get("full_name") or r.get("name"),"mimeType":"github/repository"} for r in response.json()]
        elif connection.provider=="dropbox":
            response=httpx.post("https://api.dropboxapi.com/2/files/list_folder",headers={"Authorization":f"Bearer {provider_token}","Content-Type":"application/json"},json={"path":connection.external_id or "","recursive":True,"limit":100},timeout=10)
            response.raise_for_status(); items=[{"id":e.get("id") or e.get("path_lower"),"name":e.get("path_display") or e.get("name"),"mimeType":e.get(".tag","dropbox/item")} for e in response.json().get("entries",[])]
        elif connection.provider in {"onedrive","sharepoint","gmail"}:
            if connection.provider=="gmail":
                response=httpx.get("https://gmail.googleapis.com/gmail/v1/users/me/messages",headers={"Authorization":f"Bearer {provider_token}"},params={"maxResults":100},timeout=10)
                response.raise_for_status(); items=[{"id":m.get("id"),"name":f"Gmail message {m.get('id')}","mimeType":"gmail/message"} for m in response.json().get("messages",[])]
            else:
                graph_url="https://graph.microsoft.com/v1.0/me/drive/root/children" if connection.provider=="onedrive" else connection.external_id
                if not graph_url: raise HTTPException(400,"A Microsoft Graph or SharePoint API URL is required")
                response=httpx.get(graph_url if graph_url.startswith("http") else "https://graph.microsoft.com/v1.0/me/drive/root/children",headers={"Authorization":f"Bearer {provider_token}"},params={"$top":100},timeout=10)
                response.raise_for_status(); items=[{"id":x.get("id"),"name":x.get("name"),"mimeType":x.get("file",{}).get("mimeType") or "onedrive/item"} for x in response.json().get("value",[])]
        for item in items:
            metadata={"provider":connection.provider,"external_id":item.get("id"),"mimeType":item.get("mimeType")}
            if connection.provider == "local_files":
                metadata.update({"absolute_path":item.get("absolute_path"),"root_path":item.get("root_path"),"size":item.get("size")})
                existing=next((r for r in db.query(Resource).filter_by(organization_id=org_id(identity)).all()
                               if (r.metadata_json or {}).get("absolute_path") == item.get("absolute_path")),None)
            else:
                existing=next((r for r in db.query(Resource).filter_by(organization_id=org_id(identity)).all()
                               if (r.metadata_json or {}).get("provider")==connection.provider
                               and ((item.get("id") is not None and str((r.metadata_json or {}).get("external_id"))==str(item.get("id")))
                                    or (item.get("id") is None and r.name==(item.get("name") or connection.name)))),None)
            if existing:
                existing.metadata_json=metadata
                existing.connection_status="connected"
                continue
            resource=Resource(organization_id=org_id(identity),name=item.get("name") or connection.name,resource_type="api" if connection.provider=="rest_api" else "file",classification="internal",owner=connection.name,content="",metadata_json=metadata,connection_status="connected")
            db.add(resource); db.flush(); created.append(resource.id)
        log_event(db,org_id(identity),"integration.sync","allow",f"Synced {len(created)} resources from {connection.provider}",actor_id=identity["user"].id,event_type="integration")
        db.commit()
        return {"synced":len(created),"resource_ids":created}
    except httpx.HTTPError as exc:
        connection.status="error"
        db.commit()
        raise HTTPException(502,f"Provider sync failed: {type(exc).__name__}") from None

@router.get("/sdk/manifest")
def sdk_manifest():
    return {"name":"FINITE Agent SDK","version":"1.0","auth":{"agent_api_key_header":"X-Agent-Key","visitor_badge_header":"Authorization: Bearer <visitor_badge>"},"endpoints":{"register_resource":"POST /api/v1/resources","list_resources":"GET /api/v1/resources","request_access":"POST /api/v1/agent/access-requests","gateway":"POST /api/v1/gateway/resources/{resource_id}?operation=read|search","integrations":"GET /api/v1/integrations"},"operations":["read","search"]}

def resolve_local_root(raw_path: str) -> Path:
    if not raw_path:
        raise HTTPException(400,"A local filesystem folder path is required")
    root = Path(os.path.expandvars(os.path.expanduser(raw_path))).resolve(strict=False)
    if not root.exists():
        raise HTTPException(400,"Local folder does not exist")
    if not root.is_dir():
        raise HTTPException(400,"Local integration path must be a folder")
    return root


def is_path_within_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def read_local_resource(resource: Resource) -> dict:
    metadata = resource.metadata_json or {}
    if metadata.get("provider") == "uploaded":
        return {"resource_id":resource.id,"name":resource.name,"classification":resource.classification,"mime_type":metadata.get("mime_type","application/octet-stream"),"filename":metadata.get("filename",resource.name),"encoding":"base64","content":metadata.get("data","")}
    if metadata.get("provider") != "local_files":
        return {"resource_id": resource.id, "name": resource.name, "classification": resource.classification, "content": resource.content}
    raw_path = metadata.get("absolute_path")
    if not raw_path:
        raise ValueError("Local file path is missing")
    path = Path(raw_path).resolve(strict=True)
    root = Path(metadata.get("root_path", "")).resolve(strict=True)
    if not is_path_within_root(path, root):
        raise ValueError("Local file is outside the connected root")
    if path.is_symlink():
        raise ValueError("Symlinked local files are not permitted")
    if not path.is_file():
        raise ValueError("Local resource is not a file")
    if path.stat().st_size > LOCAL_FILE_MAX_BYTES:
        raise ValueError("Local file exceeds the read limit")
    if path.suffix.lower() not in TEXT_SUFFIXES:
        raise ValueError("This local file type is not readable by the MVP")
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ValueError("Local file is not valid UTF-8 text") from None
    return {"resource_id": resource.id, "name": resource.name, "classification": resource.classification, "content": content}
