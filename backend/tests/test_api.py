import os
os.environ["DATABASE_URL"]="sqlite:///./test_uaal.db"
os.environ["JWT_SECRET"]="test-secret-that-is-long-enough-for-tests-123456"
from fastapi.testclient import TestClient
from app.main import app
from app.core.database import Base, engine
from app.models import entities  # noqa

client=TestClient(app)
def reset_db():
    Base.metadata.drop_all(bind=engine); Base.metadata.create_all(bind=engine)
def setup_workspace():
    r=client.post('/api/v1/auth/register',json={"organization_name":"Test Org","full_name":"Admin User","email":"admin@example.com","password":"A-very-long-password-123!"})
    assert r.status_code==201, r.text
    return r.json()["access_token"]

def setup_live_fixture():
    token=setup_workspace(); h={"Authorization":f"Bearer {token}"}
    finance=client.post('/api/v1/agents',headers=h,json={"name":"Finance Agent","agent_type":"assistant"}).json()
    hr=client.post('/api/v1/resources',headers=h,json={"name":"Employee Handbook","resource_type":"file","classification":"confidential","content":"Leave policy"}).json()
    report=client.post('/api/v1/resources',headers=h,json={"name":"Q4 Financial Report","resource_type":"file","classification":"confidential","content":"Revenue and costs"}).json()
    client.post('/api/v1/policies',headers=h,json={"name":"Finance read","agent_ids":[finance['id']],"resource_ids":[report['id']],"operations":["read","search"]})
    return token,h,finance,report,hr

def test_complete_badge_gateway_flow_and_default_deny():
    reset_db(); token,h,agent,report,hr=setup_live_fixture()
    issue=client.post('/api/v1/badges',headers=h,json={"agent_id":agent["id"],"task_id":"finance-close","ttl_seconds":600})
    assert issue.status_code==201,issue.text
    visitor_headers={"Authorization":f"Bearer {issue.json()['visitor_token']}"}
    assert issue.json()['scopes']==[{"resource_id":report['id'],"operations":["read","search"]}]

    allowed=client.post(f"/api/v1/gateway/resources/{report['id']}?operation=read",headers=visitor_headers)
    assert allowed.status_code==200,allowed.text
    assert allowed.json()['data']['content']=="Revenue and costs"

    searched=client.post(f"/api/v1/gateway/resources/{report['id']}?operation=search",headers=visitor_headers)
    assert searched.status_code==200,searched.text
    assert searched.json()['decision']=='allow'

    unscoped=client.post(f"/api/v1/gateway/resources/{hr['id']}?operation=read",headers=visitor_headers)
    assert unscoped.status_code==403
    unauthenticated=client.post(f"/api/v1/gateway/resources/{report['id']}?operation=read")
    assert unauthenticated.status_code==403

def test_cross_tenant_resource_is_not_disclosed():
    from app.models.entities import Organization, Resource
    from app.core.database import SessionLocal
    reset_db(); token,h,agent,report,hr=setup_live_fixture()
    badge=client.post('/api/v1/badges',headers=h,json={"agent_id":agent['id'],"task_id":"tenant-check","ttl_seconds":600}).json()
    db=SessionLocal(); other_org=Organization(name='Other Tenant'); db.add(other_org); db.flush()
    foreign=Resource(organization_id=other_org.id,name='Private Other Tenant File',resource_type='file',classification='restricted',content='must never be returned')
    db.add(foreign); db.commit(); foreign_id=foreign.id; db.close()
    response=client.post(f'/api/v1/gateway/resources/{foreign_id}?operation=read',headers={"Authorization":f"Bearer {badge['visitor_token']}"})
    assert response.status_code==403
    allowed=client.post(f'/api/v1/gateway/resources/{report['id']}?operation=read',headers={"Authorization":f"Bearer {badge['visitor_token']}"})
    assert allowed.status_code==200

def test_escalation_approval_and_audit_integrity():
    reset_db(); token,h,agent,report,hr=setup_live_fixture()
    req=client.post('/api/v1/agent/access-requests',headers={"X-Agent-Key":agent['api_key']},json={"resource_id":hr['id'],"operation":"read","justification":"The task requires verifying a cross-department staffing cost assumption."})
    assert req.status_code==201,req.text
    review=client.post(f"/api/v1/access-requests/{req.json()['id']}/review",headers=h,json={"decision":"approve"})
    assert review.status_code==200 and review.json()['status']=='approved'
    badge=client.post('/api/v1/badges',headers=h,json={"agent_id":agent['id'],"task_id":"approved-follow-up","ttl_seconds":600})
    assert badge.status_code==201,badge.text
    read=client.post(f"/api/v1/gateway/resources/{hr['id']}?operation=read",headers={"Authorization":f"Bearer {badge.json()['visitor_token']}"})
    assert read.status_code==200
    integrity=client.get('/api/v1/audit/verify',headers=h)
    assert integrity.status_code==200 and integrity.json()['valid'] is True, integrity.text

def test_expired_badge_is_denied():
    from datetime import datetime, timedelta, timezone
    from app.models.entities import Badge
    reset_db(); token,h,agent,report,hr=setup_live_fixture()
    badge=client.post('/api/v1/badges',headers=h,json={"agent_id":agent['id'],"task_id":"short-task","ttl_seconds":60}).json()
    from app.core.database import SessionLocal
    db=SessionLocal(); record=db.query(Badge).filter_by(id=badge['badge_id']).first(); record.expires_at=datetime.now(timezone.utc)-timedelta(seconds=1); db.commit(); db.close()
    response=client.post(f"/api/v1/gateway/resources/{report['id']}?operation=read",headers={"Authorization":f"Bearer {badge['visitor_token']}"})
    assert response.status_code==403

def test_refresh_token_rotation_rejects_reuse():
    reset_db()
    registered=client.post('/api/v1/auth/register',json={"organization_name":"Rotation Org","full_name":"Admin User","email":"rotate@example.com","password":"A-very-long-password-123!"}).json()
    first=registered['refresh_token']
    rotated=client.post('/api/v1/auth/refresh',json={"refresh_token":first})
    assert rotated.status_code==200
    assert rotated.json()['refresh_token'] != first
    reuse=client.post('/api/v1/auth/refresh',json={"refresh_token":first})
    assert reuse.status_code==401

def test_local_filesystem_integration_sync_and_gateway_read(tmp_path):
    reset_db()
    token=setup_workspace(); h={"Authorization":f"Bearer {token}"}
    folder=tmp_path/"approved"
    folder.mkdir()
    local_file=folder/"brief.md"
    local_file.write_text("Local approved content",encoding="utf-8")
    outside=tmp_path/"secret.txt"
    outside.write_text("Not in the approved root",encoding="utf-8")

    connected=client.post('/api/v1/integrations',headers=h,json={"provider":"local_files","name":"Local approved folder","external_id":str(folder)})
    assert connected.status_code==201,connected.text

    sync=client.post(f"/api/v1/integrations/{connected.json()['id']}/sync",headers=h)
    assert sync.status_code==200,sync.text
    assert sync.json()['synced']==1

    resource_id=sync.json()['resource_ids'][0]
    agent=client.post('/api/v1/agents',headers=h,json={"name":"Local File Agent","agent_type":"assistant"}).json()
    client.post('/api/v1/policies',headers=h,json={"name":"Local read","agent_ids":[agent['id']],"resource_ids":[resource_id],"operations":["read","search"]})
    badge=client.post('/api/v1/badges',headers=h,json={"agent_id":agent['id'],"task_id":"local-file-task","ttl_seconds":600}).json()

    read=client.post(f'/api/v1/gateway/resources/{resource_id}?operation=read',headers={"Authorization":f"Bearer {badge['visitor_token']}"})
    assert read.status_code==200,read.text
    assert read.json()['data']['content']=="Local approved content"

    resources=client.get('/api/v1/resources',headers=h).json()
    assert all(r['name']=='brief.md' for r in resources)

def test_create_resource_accepts_real_local_file(tmp_path):
    reset_db()
    token=setup_workspace(); h={"Authorization":f"Bearer {token}"}
    local_file=tmp_path/"operating-report.txt"
    local_file.write_text("Content read from the operating system",encoding="utf-8")

    created=client.post('/api/v1/resources',headers=h,json={"name":"Operating Report","resource_type":"file","classification":"confidential","owner":"Operations","metadata":{"provider":"local_files","local_path":str(local_file)}})
    assert created.status_code==201,created.text
    resource_id=created.json()['id']

    agent=client.post('/api/v1/agents',headers=h,json={"name":"Operations Agent","agent_type":"assistant"}).json()
    client.post('/api/v1/policies',headers=h,json={"name":"Operations local read","agent_ids":[agent['id']],"resource_ids":[resource_id],"operations":["read","search"]})
    badge=client.post('/api/v1/badges',headers=h,json={"agent_id":agent['id'],"task_id":"operations-file","ttl_seconds":600}).json()

    read=client.post(f'/api/v1/gateway/resources/{resource_id}?operation=read',headers={"Authorization":f"Bearer {badge['visitor_token']}"})
    assert read.status_code==200,read.text
    assert read.json()['data']['content']=="Content read from the operating system"

def test_uploaded_resource_is_only_read_with_badge():
    import base64
    reset_db()
    token=setup_workspace(); h={"Authorization":f"Bearer {token}"}
    payload=base64.b64encode(b"task-private-file").decode("ascii")
    created=client.post('/api/v1/resources',headers=h,json={"name":"Contract","resource_type":"file","classification":"confidential","metadata":{"upload":{"filename":"contract.pdf","mime_type":"application/pdf","size":16,"encoding":"base64","data":payload}}})
    assert created.status_code==201,created.text
    resource_id=created.json()['id']

    denied=client.post(f'/api/v1/gateway/resources/{resource_id}?operation=read')
    assert denied.status_code==403

    agent=client.post('/api/v1/agents',headers=h,json={"name":"Contract Agent","agent_type":"assistant"}).json()
    client.post('/api/v1/policies',headers=h,json={"name":"Contract read","agent_ids":[agent['id']],"resource_ids":[resource_id],"operations":["read"]})
    badge=client.post('/api/v1/badges',headers=h,json={"agent_id":agent['id'],"task_id":"contract-review","ttl_seconds":600}).json()
    read=client.post(f'/api/v1/gateway/resources/{resource_id}?operation=read',headers={"Authorization":f"Bearer {badge['visitor_token']}"})
    assert read.status_code==200,read.text
    assert read.json()['data']['encoding']=='base64'

def test_integration_provider_sync_matrix(monkeypatch):
    from app.core.database import SessionLocal
    from app.models.entities import Resource

    reset_db()
    token=setup_workspace(); h={"Authorization":f"Bearer {token}"}

    class MockResponse:
        def __init__(self,payload): self._payload=payload
        def raise_for_status(self): return None
        def json(self): return self._payload

    def mock_get(url,**kwargs):
        if "gmail.googleapis.com" in url:
            return MockResponse({"messages":[{"id":"mail1"}]})
        if "googleapis.com" in url:
            return MockResponse({"files":[{"id":"g1","name":"Google file","mimeType":"text/plain"}]})
        if "api.github.com" in url:
            return MockResponse([{"id":1,"name":"repo","full_name":"workspace/repo"}])
        if "graph.microsoft.com" in url:
            return MockResponse({"value":[{"id":"ms1","name":"OneDrive item","file":{"mimeType":"text/plain"}}]})
        if url.startswith("https://rest.example.test"):
            return MockResponse({"ok":True})
        return MockResponse({})

    def mock_post(url,**kwargs):
        if "notion.com" in url:
            return MockResponse({"results":[{"id":"n1","properties":{"title":{"title":[{"plain_text":"Notion page"}]}},"url":"https://notion.test/n1"}]})
        if "slack.com" in url:
            return MockResponse({"ok":True,"channels":[{"id":"c1","name":"general"}]})
        if "dropboxapi.com" in url:
            return MockResponse({"entries":[{"id":"d1","path_display":"/Documents/report.txt",".tag":"file"}]})
        return MockResponse({})

    monkeypatch.setattr("app.api.platform.httpx.get",mock_get)
    monkeypatch.setattr("app.api.platform.httpx.post",mock_post)

    cases=[
        ("google_drive","","g1"),("google_docs","","g1"),("gmail","","mail1"),
        ("notion","","n1"),("onedrive","","ms1"),
        ("sharepoint","https://graph.microsoft.com/v1.0/sites/site-id/drive/root/children","ms1"),
        ("dropbox","/Documents","d1"),("slack","","c1"),("github","","1"),
        ("rest_api","https://rest.example.test/resource","https://rest.example.test/resource")
    ]
    for provider,external_id,expected_external_id in cases:
        connected=client.post('/api/v1/integrations',headers=h,json={"provider":provider,"name":provider,"external_id":external_id,"access_token":"test-token"})
        assert connected.status_code==201,(provider,connected.text)
        sync=client.post(f"/api/v1/integrations/{connected.json()['id']}/sync",headers=h)
        assert sync.status_code==200,(provider,sync.text)
        assert sync.json()['synced']>=1,(provider,sync.text)
        with SessionLocal() as db:
            resources=db.query(Resource).filter(Resource.id.in_(sync.json()['resource_ids'])).all()
            assert any((resource.metadata_json or {}).get('external_id')==expected_external_id for resource in resources),(provider,resources)
