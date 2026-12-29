from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
import stripe

from app.core.config import settings
from app.core.database import get_db
from app.api.dependencies import current_identity
from app.models.entities import BillingSubscription, StripeWebhookEvent

router = APIRouter(prefix="/billing", tags=["billing"])

class CheckoutIn(BaseModel):
    plan: Literal["starter", "pro", "enterprise"]


def configure_stripe():
    if not settings.stripe_secret_key:
        raise HTTPException(503, "Stripe is not configured")
    stripe.api_key = settings.stripe_secret_key


def subscription_for(db: Session, organization_id: str):
    subscription = db.query(BillingSubscription).filter_by(organization_id=organization_id).first()
    if not subscription:
        subscription = BillingSubscription(organization_id=organization_id, plan="free", status="active")
        db.add(subscription)
        db.commit()
        db.refresh(subscription)
    return subscription


def stripe_value(resource, key: str, default=None):
    if isinstance(resource, dict):
        return resource.get(key, default)
    getter = getattr(resource, "get", None)
    return getter(key, default) if getter else getattr(resource, key, default)


def stripe_id(value):
    if isinstance(value, dict):
        return value.get("id")
    return getattr(value, "id", value)


def sync_subscription(db: Session, stripe_subscription, organization_id: str | None = None):
    metadata = stripe_value(stripe_subscription, "metadata", {}) or {}
    customer_id = stripe_id(stripe_value(stripe_subscription, "customer"))
    organization_id = organization_id or metadata.get("organization_id")
    subscription = None
    if organization_id:
        subscription = db.query(BillingSubscription).filter_by(organization_id=organization_id).first()
    if not subscription and customer_id:
        subscription = db.query(BillingSubscription).filter_by(stripe_customer_id=customer_id).first()
    if not subscription:
        return False

    subscription.stripe_customer_id = customer_id or subscription.stripe_customer_id
    subscription.stripe_subscription_id = stripe_id(stripe_value(stripe_subscription, "id")) or subscription.stripe_subscription_id
    subscription.status = stripe_value(stripe_subscription, "status", subscription.status)

    plan_by_price = {
        settings.stripe_starter_price_id: "starter",
        settings.stripe_pro_price_id: "pro",
        settings.stripe_enterprise_price_id: "enterprise",
    }
    items = stripe_value(stripe_value(stripe_subscription, "items", {}), "data", []) or []
    for item in items:
        price = stripe_value(item, "price", {}) or {}
        price_id = str(stripe_id(price) or "")
        plan = plan_by_price.get(price_id)
        if plan:
            subscription.plan = plan
            break

    period_end = stripe_value(stripe_subscription, "current_period_end")
    if period_end is None and items:
        period_end = stripe_value(items[0], "current_period_end")
    if period_end:
        subscription.current_period_end = datetime.fromtimestamp(int(period_end), tz=timezone.utc)
    return True


@router.get("/status")
def billing_status(identity=Depends(current_identity), db: Session = Depends(get_db)):
    subscription = subscription_for(db, identity["organization_id"])
    is_administrator = identity["role"] == "owner"
    return {
        "plan": "admin-included" if is_administrator else subscription.plan,
        "status": "included" if is_administrator else subscription.status,
        "admin_bypass": is_administrator,
        "current_period_end": subscription.current_period_end,
        "available_plans": {
            "starter": bool(settings.stripe_starter_price_id),
            "pro": bool(settings.stripe_pro_price_id),
            "enterprise": bool(settings.stripe_enterprise_price_id),
        },
        "billing_portal_available": bool(subscription.stripe_customer_id),
    }


@router.post("/checkout")
def create_checkout(body: CheckoutIn, identity=Depends(current_identity), db: Session = Depends(get_db)):
    if identity["role"] != "owner":
        raise HTTPException(403, "Only a workspace owner can manage billing")
    if identity["role"] == "owner":
        return {"admin_bypass": True, "checkout_url": None, "message": "Administrator billing is included"}
    configure_stripe()
    prices = {
        "starter": settings.stripe_starter_price_id,
        "pro": settings.stripe_pro_price_id,
        "enterprise": settings.stripe_enterprise_price_id,
    }
    price_id = prices.get(body.plan)
    if not price_id:
        raise HTTPException(503, "The selected Stripe plan is not configured")

    organization_id = identity["organization_id"]
    subscription = subscription_for(db, organization_id)
    if subscription.stripe_subscription_id and subscription.status in {"active", "trialing", "past_due"}:
        raise HTTPException(409, "This workspace already has a subscription. Use the billing portal to manage it.")
    if not subscription.stripe_customer_id:
        try:
            customer = stripe.Customer.create(
                email=identity["user"].email,
                name=identity["user"].full_name,
                metadata={"organization_id": organization_id},
                idempotency_key=f"uaal-customer-{organization_id}",
            )
        except Exception:
            raise HTTPException(502, "Stripe customer creation failed") from None
        subscription.stripe_customer_id = customer.id
        db.commit()

    try:
        session = stripe.checkout.Session.create(
            mode="subscription",
            customer=subscription.stripe_customer_id,
            line_items=[{"price": price_id, "quantity": 1}],
            success_url=f"{settings.frontend_origin}/billing?status=success",
            cancel_url=f"{settings.frontend_origin}/billing?status=cancelled",
            metadata={"organization_id": organization_id},
            subscription_data={"metadata": {"organization_id": organization_id}},
        )
    except Exception:
        raise HTTPException(502, "Stripe checkout session creation failed") from None
    return {"checkout_url": session.url}


@router.post("/portal")
def create_portal(identity=Depends(current_identity), db: Session = Depends(get_db)):
    if identity["role"] != "owner":
        raise HTTPException(403, "Only a workspace owner can manage billing")
    configure_stripe()
    subscription = subscription_for(db, identity["organization_id"])
    if not subscription.stripe_customer_id:
        raise HTTPException(400, "No Stripe customer is associated with this workspace")
    try:
        session = stripe.billing_portal.Session.create(
            customer=subscription.stripe_customer_id,
            return_url=f"{settings.frontend_origin}/billing",
        )
    except Exception:
        raise HTTPException(502, "Stripe billing portal session creation failed") from None
    return {"portal_url": session.url}


@router.post("/webhook")
async def stripe_webhook(request: Request, db: Session = Depends(get_db)):
    if not settings.stripe_webhook_secret:
        raise HTTPException(503, "Stripe webhook secret is not configured")
    payload = await request.body()
    signature = request.headers.get("stripe-signature")
    try:
        event = stripe.Webhook.construct_event(payload, signature, settings.stripe_webhook_secret)
    except Exception:
        raise HTTPException(400, "Invalid Stripe webhook signature or payload") from None

    event_id = stripe_value(event, "id")
    event_type = stripe_value(event, "type")
    data_object = stripe_value(stripe_value(event, "data", {}), "object", {})
    if not event_id or not event_type:
        raise HTTPException(400, "Stripe event is missing its ID or type")
    if db.query(StripeWebhookEvent).filter_by(event_id=event_id).first():
        return {"received": True, "duplicate": True}

    if event_type == "checkout.session.completed":
        stripe_subscription_id = stripe_id(stripe_value(data_object, "subscription"))
        if stripe_subscription_id:
            configure_stripe()
            metadata = stripe_value(data_object, "metadata", {}) or {}
            try:
                stripe_subscription = stripe.Subscription.retrieve(stripe_subscription_id)
            except Exception:
                raise HTTPException(502, "Unable to retrieve the completed Stripe subscription") from None
            sync_subscription(db, stripe_subscription, metadata.get("organization_id"))
    elif event_type in {"customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"}:
        sync_subscription(db, data_object)
        if event_type == "customer.subscription.deleted":
            customer_id = stripe_id(stripe_value(data_object, "customer"))
            subscription = db.query(BillingSubscription).filter_by(stripe_customer_id=customer_id).first() if customer_id else None
            if subscription:
                subscription.plan = "free"
                subscription.status = "canceled"

    db.add(StripeWebhookEvent(event_id=event_id, event_type=event_type))
    db.commit()

    return {"received": True}
