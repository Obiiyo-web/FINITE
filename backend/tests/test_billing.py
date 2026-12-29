from fastapi.testclient import TestClient

from app.api import billing
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.main import app
from app.models.entities import BillingSubscription, Organization, StripeWebhookEvent

client = TestClient(app)


def reset_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)


def create_organization():
    db = SessionLocal()
    organization = Organization(name="Billing Test Workspace")
    db.add(organization)
    db.commit()
    organization_id = organization.id
    db.add(BillingSubscription(organization_id=organization_id, plan="free", status="active"))
    db.commit()
    db.close()
    return organization_id


def test_checkout_webhook_syncs_subscription_and_ignores_duplicate(monkeypatch):
    reset_db()
    organization_id = create_organization()
    monkeypatch.setattr(settings, "stripe_webhook_secret", "whsec_test")
    monkeypatch.setattr(settings, "stripe_secret_key", "sk_test")
    monkeypatch.setattr(settings, "stripe_pro_price_id", "price_pro")
    monkeypatch.setattr(settings, "stripe_enterprise_price_id", "price_enterprise")
    event = {
        "id": "evt_checkout_complete",
        "type": "checkout.session.completed",
        "data": {"object": {
            "customer": "cus_test",
            "subscription": "sub_test",
            "metadata": {"organization_id": organization_id},
        }},
    }
    stripe_subscription = {
        "id": "sub_test",
        "customer": "cus_test",
        "status": "active",
        "metadata": {"organization_id": organization_id},
        "current_period_end": 1_800_000_000,
        "items": {"data": [{"price": {"id": "price_pro"}}]},
    }
    retrieve_calls = []
    monkeypatch.setattr(billing.stripe.Webhook, "construct_event", lambda *args: event)
    monkeypatch.setattr(billing.stripe.Subscription, "retrieve", lambda subscription_id: retrieve_calls.append(subscription_id) or stripe_subscription)

    response = client.post("/api/v1/billing/webhook", content=b"signed-payload", headers={"stripe-signature": "sig"})
    assert response.status_code == 200, response.text
    duplicate = client.post("/api/v1/billing/webhook", content=b"signed-payload", headers={"stripe-signature": "sig"})
    assert duplicate.status_code == 200 and duplicate.json()["duplicate"] is True

    db = SessionLocal()
    subscription = db.query(BillingSubscription).filter_by(organization_id=organization_id).one()
    event_count = db.query(StripeWebhookEvent).count()
    db.close()
    assert subscription.plan == "pro"
    assert subscription.status == "active"
    assert subscription.stripe_customer_id == "cus_test"
    assert subscription.stripe_subscription_id == "sub_test"
    assert subscription.current_period_end is not None
    assert retrieve_calls == ["sub_test"]
    assert event_count == 1


def test_subscription_deleted_returns_workspace_to_free(monkeypatch):
    reset_db()
    organization_id = create_organization()
    db = SessionLocal()
    db.query(BillingSubscription).filter_by(organization_id=organization_id).update({
        "stripe_customer_id": "cus_test",
        "stripe_subscription_id": "sub_test",
        "plan": "pro",
        "status": "active",
    })
    db.commit()
    db.close()
    monkeypatch.setattr(settings, "stripe_webhook_secret", "whsec_test")
    event = {
        "id": "evt_subscription_deleted",
        "type": "customer.subscription.deleted",
        "data": {"object": {
            "id": "sub_test",
            "customer": "cus_test",
            "status": "canceled",
            "metadata": {"organization_id": organization_id},
        }},
    }
    monkeypatch.setattr(billing.stripe.Webhook, "construct_event", lambda *args: event)

    response = client.post("/api/v1/billing/webhook", content=b"signed-payload", headers={"stripe-signature": "sig"})
    assert response.status_code == 200, response.text
    db = SessionLocal()
    subscription = db.query(BillingSubscription).filter_by(organization_id=organization_id).one()
    db.close()
    assert subscription.plan == "free"
    assert subscription.status == "canceled"