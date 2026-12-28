"""
Cyraduct — reference implementation.

An open, vendor-neutral reliance and consequence-boundary protocol for
AI agent actions. Converts governance and assurance evidence into
machine-enforceable reliance limits, with independent Ed25519-signed
receipts, revocation, evidence registration, and conformance testing.

Run locally:
    uvicorn main:app --reload

Deploy: see README.md for Railway instructions.
"""
import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.routers import advisory, attested, broker, conformance, admin, evidence, indepora, receipts as receipts_router, runtime, partners, analytics, approvals
from app.storage import init_db
from app import crypto, config
from app.rate_limit import limiter
from app.request_limits import RequestSizeLimitMiddleware

app = FastAPI(
    title="Cyraduct",
    description=(
        "Open, vendor-neutral reliance and consequence-boundary protocol. "
        "Receipts are Ed25519-signed and independently verifiable via "
        "/v1/public-key — no trust in this server required to verify one. "
        "See /v1/conformance/fixtures for published test vectors, "
        "including cases the protocol must refuse."
    ),
    version="0.4.0",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(RequestSizeLimitMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv("CYRADUCT_ALLOWED_ORIGINS", "https://cyraduct.com").split(",") if origin.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(advisory.router)
app.include_router(attested.router)
app.include_router(broker.router)
app.include_router(conformance.router)
app.include_router(admin.router)
app.include_router(evidence.router)
app.include_router(indepora.router)
app.include_router(receipts_router.router)
app.include_router(runtime.router)
app.include_router(partners.router)
app.include_router(analytics.router)
app.include_router(approvals.router)

# Initialize storage at import time so it's ready even under test clients
# that don't trigger startup events (and again on startup for safety).
init_db()
config.validate_startup()


@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/")
def root():
    return {
        "service": "cyraduct",
        "version": "0.4.0",
        "tiers": ["advisory", "attested", "broker", "runtime"],
        "docs": "/docs",
        "public_key": "/v1/public-key",
        "conformance_fixtures": "/v1/conformance/fixtures",
    }


@app.api_route("/healthz", methods=["GET", "HEAD"])
def healthz():
    return {"status": "ok"}


@app.get("/health")
def health():
    return {"status": "ok", "service": "cyraduct", "environment": config.ENVIRONMENT}


@app.get("/v1/public-key")
def public_key():
    """The Ed25519 public key used to sign all receipts. Fetch this once
    and verify receipts locally — you do not need to trust or call back
    to this server to check a receipt's authenticity. See
    verify_receipt.py in the repo for a standalone verification example."""
    return {
        "key_id": crypto.key_id(),
        "alg": "Ed25519",
        "public_key_b64": crypto.public_key_b64(),
        "algorithm": "Ed25519",
        "public_key": crypto.public_key_b64(),
        "status": "active",
    }
