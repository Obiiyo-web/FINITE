import hashlib, json
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.models.entities import AuditEvent, Organization

def _canonical_time(value):
    if value.tzinfo is None: value=value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()

def append_event(db: Session, *, organization_id: str, operation: str, decision: str, reason: str,
                 actor_type: str="system", actor_id=None, agent_id=None, resource_id=None,
                 event_type: str="access", request_id: str=""):
    # PostgreSQL serializes per-tenant audit appends by locking the owning tenant row.
    db.query(Organization).filter_by(id=organization_id).with_for_update().first()
    previous=db.query(AuditEvent).filter_by(organization_id=organization_id).order_by(desc(AuditEvent.sequence)).first()
    previous_hash=previous.event_hash if previous else "GENESIS"
    sequence=(previous.sequence + 1) if previous else 1
    created=datetime.now(timezone.utc)
    payload={"organization_id":organization_id,"actor_type":actor_type,"actor_id":actor_id,"agent_id":agent_id,
             "resource_id":resource_id,"operation":operation,"decision":decision,"reason":reason,
             "request_id":request_id,"event_type":event_type,"created_at":_canonical_time(created),"previous_hash":previous_hash,"sequence":sequence}
    digest=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":" )).encode()).hexdigest()
    event=AuditEvent(**{k:v for k,v in payload.items() if k not in {"previous_hash","created_at"}},previous_hash=previous_hash,event_hash=digest,created_at=created)
    db.add(event)
    return event

def verify_chain(events):
    previous="GENESIS"
    for e in events:
        payload={"organization_id":e.organization_id,"actor_type":e.actor_type,"actor_id":e.actor_id,"agent_id":e.agent_id,
                 "resource_id":e.resource_id,"operation":e.operation,"decision":e.decision,"reason":e.reason,
                 "request_id":e.request_id,"event_type":e.event_type,"created_at":_canonical_time(e.created_at),"previous_hash":previous,"sequence":e.sequence}
        digest=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":" )).encode()).hexdigest()
        if e.previous_hash!=previous or e.event_hash!=digest: return False
        previous=e.event_hash
    return True
