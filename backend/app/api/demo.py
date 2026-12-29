from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.api.dependencies import current_identity
from app.models.entities import Agent, Resource, Policy, AuditEvent
from app.core.security import new_secret, hash_secret
from app.services.audit import append_event

router=APIRouter(prefix="/demo",tags=["demo"])
@router.post("/seed")
def seed(identity=Depends(current_identity),db:Session=Depends(get_db)):
    org=identity["organization_id"]
    if db.query(Agent).filter_by(organization_id=org).count() or db.query(Resource).filter_by(organization_id=org).count():
        return {"seeded":False,"message":"Workspace already contains agents or resources; no changes made."}
    agents=[]; keys={}
    for name,owner in [("Finance Agent","Finance Team"),("HR Agent","People Operations"),("Research Agent","Research Team")]:
        key="uaal_agent_"+new_secret(); a=Agent(organization_id=org,name=name,owner=owner,description="Seeded demonstration agent",agent_type="assistant",api_key_hash=hash_secret(key))
        db.add(a); db.flush(); agents.append(a); keys[name]=key
    docs=[]
    for name,classification,content in [
      ("Q4 Financial Report","confidential","Revenue: 4.2M. Operating costs: 2.1M. Net operating result: 2.1M."),
      ("Employee Handbook","confidential","Leave policy: employees request annual leave through their manager."),
      ("Market Research Brief","internal","Market overview: customer demand is growing across the target segment."),
      ("Public Company Overview","public","The organisation provides software and technology services.")]:
        r=Resource(organization_id=org,name=name,resource_type="file",classification=classification,owner="Workspace Admin",content=content)
        db.add(r); db.flush(); docs.append(r)
    grants=[([agents[0].id],[docs[0].id],["read","search"]),([agents[1].id],[docs[1].id],["read"]),([agents[2].id],[docs[2].id,docs[3].id],["read","search"])]
    for idx,(agent_ids,resource_ids,ops) in enumerate(grants):
        db.add(Policy(organization_id=org,name=["Finance read access","HR read access","Research read access"][idx],description="Seeded least-privilege demonstration policy",agent_ids=agent_ids,resource_ids=resource_ids,operations=ops,requires_approval=False))
    append_event(db,organization_id=org,actor_type="admin",actor_id=identity["user"].id,operation="demo.seed",decision="allow",reason="Created three demo agents, four resources and three policies",request_id="demo-seed",event_type="system")
    db.commit()
    return {"seeded":True,"agents":[{"name":a.name,"id":a.id,"api_key":keys[a.name]} for a in agents],"resources":[{"name":r.name,"id":r.id,"classification":r.classification} for r in docs],"note":"API keys are shown once. Store them securely."}
